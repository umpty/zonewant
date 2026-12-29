// Package plan says how long a run takes.
package plan

import "time"

// Estimate returns the time that the questions to one server take. The pace
// is the rate that was asked for, unless the server is so far away that the
// questions that are open at one time cannot reach it.
func Estimate(questions, rate, workers int, slowest time.Duration) time.Duration {
	perSecond := 0.0

	if rate > 0 {
		perSecond = float64(rate)
	}

	if slowest > 0 && workers > 0 {
		reach := float64(workers) / slowest.Seconds()
		if perSecond == 0 || reach < perSecond {
			perSecond = reach
		}
	}

	if perSecond == 0 {
		return 0
	}

	return time.Duration(float64(questions) / perSecond * float64(time.Second))
}

// Fits tells whether the run is shorter than the limit. No limit always fits.
func Fits(estimate, limit time.Duration) bool {
	return limit <= 0 || estimate <= limit
}

// SilentType returns the most that a type costs that a server does not answer
// for: the questions that are open and the first few names each wait for the
// tries over UDP and the one over TCP, and then the type is not asked any more.
func SilentType(timeout time.Duration, workers, giveUp, tries int) time.Duration {
	if workers <= 0 {
		return 0
	}

	waits := time.Duration(tries+1) * timeout

	return time.Duration(giveUp+workers) * waits / time.Duration(workers)
}

// SlowType returns the most that a type costs that a server refuses or answers
// slowly: the budget of waiting in total, shared by the questions that are open
// at one time, and the last replies that were already on their way.
func SlowType(budget, timeout time.Duration, workers, tries int) time.Duration {
	if workers <= 0 {
		return 0
	}

	return budget/time.Duration(workers) + time.Duration(tries+1)*timeout
}
