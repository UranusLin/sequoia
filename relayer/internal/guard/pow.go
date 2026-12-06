package guard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Proof of work for free, permissionless calls (a pqid Register through the
// relayer, a demo-funder deposit), so each one costs the caller some CPU.
// It is stateless apart from a small replay set: a challenge is an
// HMAC-signed token that carries its action, the SHA-256 of its subject (the
// public key being registered, or the identity being funded), the
// difficulty, an expiry and a random ID.
//
//	token = version(1) || action(1) || difficulty(1) || u64be(expires, unix s)
//	     || SHA-256(subject)(32) || random(16) || HMAC-SHA256(key, all before)(32)
//
// A solution is a nonce such that SHA-256(token || u64be(nonce)) starts
// with at least `difficulty` zero bits; on average that takes 2^difficulty
// hashes. Each token is accepted once within its lifetime.
//
// This raises the cost of each free call; it does not stop a determined
// attacker with more CPU.

const (
	powVersion = 1
	tokenLen   = 1 + 1 + 1 + 8 + 32 + 16 + 32
	macStart   = tokenLen - 32
)

// PoW actions.
const (
	ActionRegister byte = 1
	ActionFund     byte = 2
)

// PoW issues and checks challenges. The HMAC key is random per process, so
// a restart voids outstanding challenges (they are short-lived).
type PoW struct {
	mu         sync.Mutex
	now        Clock
	key        [32]byte
	difficulty int
	ttl        time.Duration
	used       map[[16]byte]int64 // random ID -> expiry (unix s), until it expires
	maxUsed    int
}

// NewPoW returns an issuer with the given difficulty (leading zero bits,
// 1-40), challenge lifetime and replay-set bound.
func NewPoW(now Clock, difficulty int, ttl time.Duration, maxUsed int) (*PoW, error) {
	if difficulty < 1 || difficulty > 40 {
		return nil, fmt.Errorf("proof-of-work difficulty must be 1 to 40 bits, got %d", difficulty)
	}
	if ttl < time.Second || maxUsed < 1 {
		return nil, errors.New("proof-of-work lifetime and replay set must be positive")
	}
	p := &PoW{now: now, difficulty: difficulty, ttl: ttl, used: map[[16]byte]int64{}, maxUsed: maxUsed}
	if _, err := rand.Read(p.key[:]); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PoW) Difficulty() int         { return p.difficulty }
func (p *PoW) Lifetime() time.Duration { return p.ttl }

// Issue returns a challenge for action on subject and its expiry.
func (p *PoW) Issue(action byte, subject string) ([]byte, time.Time) {
	exp := p.now().Add(p.ttl).Truncate(time.Second)
	t := make([]byte, 0, tokenLen)
	t = append(t, powVersion, action, byte(p.difficulty))
	t = binary.BigEndian.AppendUint64(t, uint64(exp.Unix()))
	h := sha256.Sum256([]byte(subject))
	t = append(t, h[:]...)
	var id [16]byte
	_, _ = rand.Read(id[:])
	t = append(t, id[:]...)
	return append(t, p.mac(t)...), exp
}

func (p *PoW) mac(b []byte) []byte {
	m := hmac.New(sha256.New, p.key[:])
	m.Write(b)
	return m.Sum(nil)
}

// ErrPoW is wrapped by every refusal of a proof of work.
var ErrPoW = errors.New("proof of work")

// Verify checks a solution: a token this process issued (constant-time MAC
// check), for this action and subject, not expired, at least the current
// difficulty, a nonce that meets it, and not used before. Checking and
// marking used happen under one lock, so a token passes at most once.
func (p *PoW) Verify(action byte, subject string, token []byte, nonce uint64) error {
	if len(token) != tokenLen || token[0] != powVersion {
		return fmt.Errorf("%w: malformed challenge", ErrPoW)
	}
	if !hmac.Equal(token[macStart:], p.mac(token[:macStart])) {
		return fmt.Errorf("%w: the challenge was not issued here (or the service restarted); ask for a new one", ErrPoW)
	}
	if token[1] != action {
		return fmt.Errorf("%w: the challenge is for another action", ErrPoW)
	}
	h := sha256.Sum256([]byte(subject))
	if !hmac.Equal(token[11:43], h[:]) {
		return fmt.Errorf("%w: the challenge is for another subject", ErrPoW)
	}
	if int(token[2]) < p.difficulty {
		return fmt.Errorf("%w: the challenge's difficulty is below the current %d bits", ErrPoW, p.difficulty)
	}
	exp := int64(binary.BigEndian.Uint64(token[3:11]))
	now := p.now().Unix()
	if now > exp {
		return fmt.Errorf("%w: the challenge expired; ask for a new one", ErrPoW)
	}
	if !Solves(token, nonce, int(token[2])) {
		return fmt.Errorf("%w: the nonce does not solve the challenge", ErrPoW)
	}
	var id [16]byte
	copy(id[:], token[43:59])
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, seen := p.used[id]; seen {
		return fmt.Errorf("%w: the challenge was already used", ErrPoW)
	}
	if len(p.used) >= p.maxUsed {
		for k, e := range p.used {
			if e < now {
				delete(p.used, k)
			}
		}
		if len(p.used) >= p.maxUsed {
			return fmt.Errorf("%w: too many challenges in flight; retry shortly", ErrPoW)
		}
	}
	p.used[id] = exp
	return nil
}

// Solves reports whether SHA-256(token || u64be(nonce)) starts with at
// least bits zero bits.
func Solves(token []byte, nonce uint64, bits int) bool {
	b := make([]byte, len(token)+8)
	copy(b, token)
	binary.BigEndian.PutUint64(b[len(token):], nonce)
	return LeadingZeroBits(sha256.Sum256(b)) >= bits
}

// Solve finds the first nonce that solves token (for tests and tools).
func Solve(token []byte, bits int) uint64 {
	for n := uint64(0); ; n++ {
		if Solves(token, n, bits) {
			return n
		}
	}
}

func LeadingZeroBits(h [32]byte) int {
	n := 0
	for _, c := range h {
		if c == 0 {
			n += 8
			continue
		}
		for c&0x80 == 0 {
			n++
			c <<= 1
		}
		break
	}
	return n
}
