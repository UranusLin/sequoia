package main

import (
	"context"

	"sequoia/relayer/internal/gnochain"
	"sequoia/relayer/internal/guard"
)

// Result is the outcome of one call (see gnochain.Result).
type Result = gnochain.Result

// Chain is what the relayer needs from a Gno node. Submit is only ever
// called by the queue's single worker, so it never runs concurrently and
// the account sequence is never raced.
type Chain interface {
	Submit(ctx context.Context, c *Checked, simulate bool) (Result, error)
}

// gnoChain sends checked calls as MsgCalls without coins.
type gnoChain struct{ *gnochain.Chain }

func (g gnoChain) Submit(ctx context.Context, c *Checked, simulate bool) (Result, error) {
	return g.Chain.Submit(ctx, gnochain.Call{Path: c.Path, Func: c.Func, Args: c.Args, GasWanted: c.GasWanted}, simulate)
}

// Queue serialises submissions through one worker.
type Queue = guard.Queue[*Checked, Result]

type jobResult = guard.Outcome[Result]

var ErrQueueFull = guard.ErrQueueFull

func NewQueue(chain Chain, size int, simulate bool) *Queue {
	return guard.NewQueue(size, func(ctx context.Context, c *Checked) (Result, error) {
		return chain.Submit(ctx, c, simulate)
	})
}
