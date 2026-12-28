package check

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// pacer lets one question through every 1/rate seconds.
type pacer struct {
	mutex sync.Mutex
	next  time.Time
}

func (p *pacer) wait(ctx context.Context, rate int) error {
	if rate <= 0 {
		return nil
	}

	p.mutex.Lock()

	now := time.Now()
	slot := p.next
	if slot.Before(now) {
		slot = now
	}

	p.next = slot.Add(time.Second / time.Duration(rate))

	p.mutex.Unlock()

	if delay := slot.Sub(now); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()

		select {
		case <-timer.C:
		case <-ctx.Done():
			return fmt.Errorf("waiting for a turn: %w", ctx.Err())
		}
	}

	return nil
}
