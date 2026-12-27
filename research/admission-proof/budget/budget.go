// Package budget says how much of an account's monthly included GitHub Actions
// amount is used. It reads the usage report and keeps nothing: the caller
// stores the Record.
package budget

import (
	"math"
	"strings"
	"time"
)

// State is where an account stands in the current month.
type State string

const (
	Under State = "under" // below the threshold
	Near  State = "near"  // from the threshold up to the included amount
	Over  State = "over"  // the included amount is used

	// The defaults apply where the file says nothing.
	DefaultThreshold   = 75
	DefaultWait        = 10 * time.Minute
	DefaultIncludedUSD = 12.0

	// How long the last successful read is believed.
	staleAge = 24 * time.Hour
)

// Config is the [budget] section of fallback.toml.
type Config struct {
	Enabled     bool
	Threshold   int // percent of the included amount
	Wait        time.Duration
	IncludedUSD float64
	// Accounts overrides IncludedUSD; the keys are lower case.
	Accounts map[string]float64
}

// Defaults is what a file without [budget] means.
func Defaults() Config {
	return Config{Threshold: DefaultThreshold, Wait: DefaultWait, IncludedUSD: DefaultIncludedUSD, Accounts: map[string]float64{}}
}

// Included is the monthly included amount of one account.
func (c Config) Included(login string) float64 {
	if usd, ok := c.Accounts[strings.ToLower(login)]; ok {
		return usd
	}
	return c.IncludedUSD
}

// Reading is the result of one successful usage read.
type Reading struct {
	Month    string // the month asked for, as Month writes it
	Used     float64
	Included float64
	State    State
}

// Reading classifies the amount one account used in a month.
func (c Config) Reading(login, month string, used float64) Reading {
	included := c.Included(login)
	// Whole millionths of a dollar, so that a sum such as 8.999999999999998
	// is on the boundary it stands for.
	spent, allowed := math.Round(used*1e6), math.Round(included*1e6)
	state := Under
	switch {
	case spent >= allowed:
		state = Over
	case spent*100 >= allowed*float64(c.Threshold):
		state = Near
	}
	return Reading{month, used, included, state}
}

// Month is the billing month of t: the cycle starts on the 1st, 00:00 UTC.
func Month(t time.Time) string { return t.UTC().Format("2006-01") }

// Record is what is kept for one account between reads. The zero value means
// never read. State, Used and Included mean nothing while ReadAt is zero.
type Record struct {
	Month    string    `json:"month"`
	State    State     `json:"state"` // as last read
	Used     float64   `json:"used"`  // as last read
	Included float64   `json:"included"`
	ReadAt   time.Time `json:"read_at"` // the last successful read
}

var rank = map[State]int{Under: 1, Near: 2, Over: 3}

// Advance folds one read into the record and returns the state to act on. A
// nil reading is a failed read, which changes nothing within a month. Every
// successful read sets the state, so a corrected allowance or threshold takes
// effect at once. Without a successful read this month, or with one older than 24 hours, the state to
// act on is at least near; that assumption is not stored.
func Advance(previous Record, reading *Reading, now time.Time) (Record, State) {
	month := Month(now)
	next := previous
	if next.Month != month {
		next = Record{Month: month}
	}
	// A report of another month says nothing about this one.
	if reading != nil && reading.Month == month {
		next.State = reading.State
		next.Used, next.Included, next.ReadAt = reading.Used, reading.Included, now.UTC()
	}
	act := next.State
	if (next.ReadAt.IsZero() || now.Sub(next.ReadAt) >= staleAge) && rank[act] < rank[Near] {
		act = Near
	}
	return next, act
}
