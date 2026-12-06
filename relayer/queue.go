package main

import (
	"context"
	"errors"
)

// Result is the outcome of one call.
type Result struct {
	TxHash  string `json:"txHash,omitempty"`
	Height  int64  `json:"height,omitempty"`
	GasUsed int64  `json:"gasUsed"`
	// Broadcast is false when the call was refused after simulation, so it
	// never reached a block and cost no fee.
	Broadcast bool `json:"broadcast"`
	// Error is the chain's error, including the realm's panic message, when
	// the call failed in simulation or in its block. It is public chain data.
	Error string `json:"error,omitempty"`
	// UgnotSpent is the relayer's balance change: fee plus storage deposit.
	UgnotSpent int64 `json:"ugnotSpent"`
}

// Chain is what the relayer needs from a Gno node. Submit is only ever
// called by the queue's single worker, so it never runs concurrently and
// the account sequence is never raced.
type Chain interface {
	Submit(ctx context.Context, c *Checked, simulate bool) (Result, error)
}

type job struct {
	ctx  context.Context
	call *Checked
	done chan jobResult
}

type jobResult struct {
	res Result
	err error
}

// Queue serialises submissions through one worker.
type Queue struct {
	chain    Chain
	simulate bool
	jobs     chan job
}

var ErrQueueFull = errors.New("relay queue is full")

func NewQueue(chain Chain, size int, simulate bool) *Queue {
	return &Queue{chain: chain, simulate: simulate, jobs: make(chan job, size)}
}

// Run processes jobs in arrival order until ctx is done.
func (q *Queue) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-q.jobs:
			res, err := q.chain.Submit(j.ctx, j.call, q.simulate)
			j.done <- jobResult{res, err}
		}
	}
}

// Enqueue adds a call without blocking; it fails when the queue is full.
// The returned channel yields the result once the worker has run it.
func (q *Queue) Enqueue(ctx context.Context, c *Checked) (<-chan jobResult, error) {
	j := job{ctx: context.WithoutCancel(ctx), call: c, done: make(chan jobResult, 1)}
	select {
	case q.jobs <- j:
		return j.done, nil
	default:
		return nil, ErrQueueFull
	}
}

// Len is the number of calls waiting (not counting the running one).
func (q *Queue) Len() int { return len(q.jobs) }
