package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"syscall"
	"time"

	"sequoia/relayer/internal/gnochain"
)

// Reconcile settles the entries whose deposit outcome is "unknown" (a node
// error after broadcast, a timeout, a crash while pending) by reading the
// vault on chain. It needs no key and serves no endpoint: the operator runs
// `funder -reconcile` with the funder stopped (it takes the state file's
// lock, which a running funder holds).
//
// For each unknown entry older than minAge (a broadcast transaction may
// still be in a mempool for a while):
//
//   - failed in its block (it has a transaction hash): a failed DeliverTx
//     moves no coins, so the reservation is released and the identity may
//     be funded again;
//   - pqvault.BalanceOf(id) > 0: someone deposited; it is marked funded
//     (it may have been another depositor, which only means this identity
//     is not funded twice);
//   - balance 0, no transaction hash: ambiguous. The deposit may never have
//     landed, or it landed and the visitor withdrew it all. It is released
//     only with releaseEmpty, which risks paying such an identity twice;
//     otherwise it is reported and kept.
//
// It writes a line per entry to out and saves the state.
func Reconcile(l *Ledger, q interface {
	QEval(pkgPath, expr string) (string, error)
}, vault string, minAge time.Duration, releaseEmpty bool, now func() time.Time, out io.Writer) error {
	entries := l.Entries()
	ids := make([]string, 0, len(entries))
	for id, f := range entries {
		if f.Status == "unknown" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	fmt.Fprintf(out, "%d entries, %d with an unknown outcome\n", len(entries), len(ids))
	var errs []error
	for _, id := range ids {
		f := entries[id]
		at, _ := time.Parse(time.RFC3339, f.At)
		if age := now().Sub(at); age < minAge {
			fmt.Fprintf(out, "%s  kept      reserved %s ago (under -min-age %s)\n", id, age.Round(time.Second), minAge)
			continue
		}
		if f.TxHash != "" {
			if err := l.release(id, "unknown"); err != nil {
				errs = append(errs, err)
			}
			fmt.Fprintf(out, "%s  released  failed in block %d (tx %s): no coins moved\n", id, f.Height, f.TxHash)
			continue
		}
		raw, err := q.QEval(vault, "BalanceOf("+strconv.Quote(id)+")")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: reading the vault: %v", id, err))
			fmt.Fprintf(out, "%s  kept      could not read the vault: %v\n", id, err)
			continue
		}
		bal, err := gnochain.QEvalInt64(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", id, err))
			continue
		}
		switch {
		case bal > 0:
			note := fmt.Sprintf("reconciled %s: vault balance %d ugnot", now().UTC().Format(time.RFC3339), bal)
			if err := l.Note(id, "funded", note); err != nil {
				errs = append(errs, err)
			}
			fmt.Fprintf(out, "%s  funded    vault balance %d ugnot\n", id, bal)
		case releaseEmpty:
			if err := l.release(id, "unknown"); err != nil {
				errs = append(errs, err)
			}
			fmt.Fprintf(out, "%s  released  vault balance 0 (-release-empty)\n", id)
		default:
			fmt.Fprintf(out, "%s  kept      vault balance 0: never landed, or landed and was withdrawn; -release-empty releases it\n", id)
		}
	}
	return errors.Join(errs...)
}

// Note sets id's status and note (reconcile).
func (l *Ledger) Note(id, status, note string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.st.Funded[id]
	if !ok {
		return nil
	}
	f.Status, f.Note = status, note
	l.st.Funded[id] = f
	return l.saveLocked()
}

// lockState takes an exclusive, non-blocking lock on path+".lock", held
// until the process exits: a running funder holds it, so reconcile cannot
// rewrite the state file under it, and two funders cannot share one file.
func lockState(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is locked: another funder (or reconcile) is using this state file; stop it first", path)
	}
	return f, nil
}
