package main

import (
	"bytes"
	"encoding/json"
	"sync"
	"time"
)

// Accounts that take large requests and say nothing: such an account may answer its small requests, so nothing else counts
// against it, and the relay's software may go on choosing it. This is the watch alone: it says in the log when such an
// account would be rested and for how long, and what became of the large calls that a rest would have kept from it.
// It refuses nothing, and no answer of egress shows it.
//
//   - A large call is a streamed one whose body is silentBodyBytes or more. It was silent when it ended without the head of
//     an answer, silentWait or more after it went out, because its client, the entry or the relay left. One that ended
//     sooner says nothing, and one whose head came counts as answered, whatever its body did.
//   - silentCalls silent calls of an account in a row, with no large call of it answered between, and a large call of
//     another account of the vendor answered within silentOther: the account would be rested. Without the other one the
//     cause may be the request or the vendor.
//   - The rest would take the next of silentRests. The first large call to end of those that went out after it is the trial:
//     an answer starts the account over, silence starts the next rest.
//   - A call belongs to the time it went out, whenever it ends: a rest keeps back what would go out during it, and nothing
//     that went out before. So one that went out before a rest began is no part of it and no trial.
//
// The state goes with the process.

const (
	silentBodyBytes = 1_500_000
	silentWait      = 45 * time.Second
	silentCalls     = 3
	silentOther     = 10 * time.Minute

	stackSilentEvent = "stack_account_silent"
)

// silentRests are the rests in order; the last repeats.
var silentRests = [...]time.Duration{2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

// silentKept is how many rests of an account are remembered, for the calls that went out in one and end after it.
const silentKept = 8

// silentLine is the log line. `would_rest`: a rest would begin. `kept_silent` and `kept_answered`: a large call that went out
// during a rest ended, one that the rest would have spared, or one that it would have sent elsewhere for nothing. `over`: a
// large call that went out after the rest was answered.
type silentLine struct {
	Event         string `json:"event"`
	AccountID     string `json:"account_id"`
	Vendor        string `json:"vendor"`
	State         string `json:"state"`
	RestSeconds   int64  `json:"rest_s,omitempty"`
	WaitedSeconds int64  `json:"waited_s"`
}

type silentRest struct{ from, until time.Time }

type silentAccount struct {
	// inARow silent calls, the first of which went out at since.
	inARow int
	since  time.Time
	// rests are the last ones, in order; resting is whether the last still waits for its trial, and step the next one's index.
	rests   []silentRest
	resting bool
	step    int
}

// place is whether a call that went out at begun did so during a rest, and whether it did so after every rest.
func (a *silentAccount) place(begun time.Time) (during, after bool) {
	for _, r := range a.rests {
		if !begun.Before(r.from) && begun.Before(r.until) {
			return true, false
		}
	}
	return false, len(a.rests) == 0 || !begun.Before(a.rests[len(a.rests)-1].until)
}

// silentWatch holds the accounts' counts. The zero value is ready.
type silentWatch struct {
	mu       sync.Mutex
	accounts map[string]*silentAccount
	// large is when each vendor's accounts last answered a large call, by vendor and account.
	large map[string]map[string]time.Time
}

// largeStream is whether body is a large streamed request's. A quote inside a JSON string is escaped, so the member is never
// text of a message; one of a nested object counts too, which a watch can bear and a rest could not.
func largeStream(body []byte) bool {
	return len(body) >= silentBodyBytes && (bytes.Contains(body, []byte(`"stream":true`)) || bytes.Contains(body, []byte(`"stream": true`)))
}

func (w *silentWatch) accountLocked(id string) *silentAccount {
	if w.accounts == nil {
		w.accounts, w.large = map[string]*silentAccount{}, map[string]map[string]time.Time{}
	}
	a := w.accounts[id]
	if a == nil {
		a = &silentAccount{}
		w.accounts[id] = a
	}
	return a
}

// wentSilent takes a large call of the account that went out at begun and ended at now without an answer.
func (w *silentWatch) wentSilent(account, vendor string, begun, now time.Time) *silentLine {
	waited := now.Sub(begun)
	if waited < silentWait {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	a := w.accountLocked(account)
	line := &silentLine{Event: stackSilentEvent, AccountID: account, Vendor: vendor, State: "kept_silent", WaitedSeconds: int64(waited / time.Second)}
	during, after := a.place(begun)
	if during {
		return line
	}
	if !after {
		return nil
	}
	if a.inARow == 0 || begun.Before(a.since) {
		a.since = begun
	}
	a.inARow++
	if (!a.resting && a.inARow < silentCalls) || !w.otherAnsweredLocked(account, vendor, now) {
		return nil
	}
	rest := silentRests[min(a.step, len(silentRests)-1)]
	a.rests = append(a.rests, silentRest{from: now, until: now.Add(rest)})
	a.rests = a.rests[max(0, len(a.rests)-silentKept):]
	a.step, a.resting, a.inARow = a.step+1, true, 0
	line.State, line.RestSeconds = "would_rest", int64(rest/time.Second)
	return line
}

func (w *silentWatch) otherAnsweredLocked(account, vendor string, now time.Time) bool {
	for other, at := range w.large[vendor] {
		if other != account && now.Sub(at) <= silentOther {
			return true
		}
	}
	return false
}

// answered takes the head of the vendor's answer, of any status, to a large call of the account that went out at begun;
// served is whether it was a 2xx.
func (w *silentWatch) answered(account, vendor string, served bool, begun, now time.Time) *silentLine {
	w.mu.Lock()
	defer w.mu.Unlock()
	a := w.accountLocked(account)
	if served {
		if w.large[vendor] == nil {
			w.large[vendor] = map[string]time.Time{}
		}
		w.large[vendor][account] = now
	}
	line := &silentLine{Event: stackSilentEvent, AccountID: account, Vendor: vendor, State: "kept_answered", WaitedSeconds: int64(now.Sub(begun) / time.Second)}
	during, after := a.place(begun)
	if during {
		return line
	}
	if !after || (a.inARow > 0 && begun.Before(a.since)) {
		return nil
	}
	rested := a.resting
	a.inARow, a.step, a.resting = 0, 0, false
	if !rested {
		return nil
	}
	line.State = "over"
	return line
}

// keep forgets the accounts that are not in the table.
func (w *silentWatch) keep(listed map[string]stackAccount) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id := range w.accounts {
		if _, ok := listed[id]; !ok {
			delete(w.accounts, id)
		}
	}
	for _, accounts := range w.large {
		for id := range accounts {
			if _, ok := listed[id]; !ok {
				delete(accounts, id)
			}
		}
	}
}

func (s *server) logSilent(line *silentLine) {
	if line == nil {
		return
	}
	if payload, err := json.Marshal(line); err == nil {
		s.logger.Print(string(payload))
	}
}
