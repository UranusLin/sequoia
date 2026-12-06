package guard

import (
	"context"
	"errors"
)

// Queue runs jobs one at a time, in arrival order, through one worker, so
// a service with one account never races its sequence number.
type Queue[J, R any] struct {
	run  func(context.Context, J) (R, error)
	jobs chan job[J, R]
}

type job[J, R any] struct {
	ctx  context.Context
	in   J
	done chan Outcome[R]
}

// Outcome is the result of one job.
type Outcome[R any] struct {
	Res R
	Err error
}

var ErrQueueFull = errors.New("queue is full")

// NewQueue returns a queue holding at most size waiting jobs.
func NewQueue[J, R any](size int, run func(context.Context, J) (R, error)) *Queue[J, R] {
	return &Queue[J, R]{run: run, jobs: make(chan job[J, R], size)}
}

// Run processes jobs until ctx is done.
func (q *Queue[J, R]) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-q.jobs:
			res, err := q.run(j.ctx, j.in)
			j.done <- Outcome[R]{res, err}
		}
	}
}

// Enqueue adds a job without blocking; it fails when the queue is full. The
// returned channel yields the outcome once the worker has run it, even if
// ctx is cancelled meanwhile (the job is not abandoned half-way).
func (q *Queue[J, R]) Enqueue(ctx context.Context, in J) (<-chan Outcome[R], error) {
	j := job[J, R]{ctx: context.WithoutCancel(ctx), in: in, done: make(chan Outcome[R], 1)}
	select {
	case q.jobs <- j:
		return j.done, nil
	default:
		return nil, ErrQueueFull
	}
}

// Len is the number of jobs waiting (not counting the running one).
func (q *Queue[J, R]) Len() int { return len(q.jobs) }
