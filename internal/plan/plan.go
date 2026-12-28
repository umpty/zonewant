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
