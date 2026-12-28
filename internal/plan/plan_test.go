package plan_test

import (
	"testing"
	"time"

	"github.com/umpty/zonewant/internal/plan"
)

func TestTheRateSetsThePaceOfANearServer(t *testing.T) {
	t.Parallel()

	if got := plan.Estimate(1000, 100, 4, time.Millisecond); got != 10*time.Second {
		t.Errorf("Estimate = %v, want 10s", got)
	}
}

func TestAFarServerSetsItsOwnPace(t *testing.T) {
	t.Parallel()

	got := plan.Estimate(1000, 100, 4, 150*time.Millisecond)
	if got < 37*time.Second || got > 38*time.Second {
		t.Errorf("Estimate = %v, want about 37.5s: four questions open, 150 ms each", got)
	}
}

func TestNoRateIsLimitedByTheDistanceOnly(t *testing.T) {
	t.Parallel()

	if got := plan.Estimate(400, 0, 4, 100*time.Millisecond); got != 10*time.Second {
		t.Errorf("Estimate = %v, want 10s", got)
	}

	if got := plan.Estimate(400, 0, 4, 0); got != 0 {
		t.Errorf("Estimate = %v, want nothing to say", got)
	}
}

func TestFitsIsExactAtTheLimit(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		estimate, limit time.Duration
		want            bool
	}{
		{time.Minute, time.Minute, true},
		{time.Minute + time.Nanosecond, time.Minute, false},
		{time.Hour, 0, true},
	} {
		if got := plan.Fits(test.estimate, test.limit); got != test.want {
			t.Errorf("Fits(%v, %v) = %v", test.estimate, test.limit, got)
		}
	}
}

func TestASilentTypeCostsAFixedTime(t *testing.T) {
	t.Parallel()

	if got := plan.SilentType(2*time.Second, 4, 3, 2); got != 10*time.Second+500*time.Millisecond {
		t.Errorf("SilentType = %v, want 42s: seven questions of six seconds, four at a time", got)
	}

	if got := plan.SilentType(time.Second, 0, 3, 2); got != 0 {
		t.Errorf("SilentType = %v", got)
	}
}
