package main

import "time"

// An account that a push leaves out while its token is being renewed (persist first alone). The lane leaves an account out
// for a moment too, for example while its proxy changes, and then pushes it again with the vault's tokens. By then the
// vendor may have answered the renewal: the refresh token in the vault is used up, and the new one was dropped with the
// account. So egress keeps such an account aside until the renewal has ended and the lane has written what came of it. It
// serves nothing meanwhile: only recordLogin, the record of its renewals, the lane's read (tokens) and its ack see it, and a push that brings the
// account back takes it from there as if it had never left (put).

// leftAccountKept bounds how long an account stays aside: one that the lane does not know any more is never acknowledged.
// It is looked at when a push comes (the lane sends one a minute at least). Without pushes the account stays until the next
// one or the lease's end, which is what saves its token while the lane is away; a deleted account's token stays as long.
const leftAccountKept = 10 * time.Minute

type leftAccount struct {
	account *opsAccount
	since   time.Time
}

// setAsideLocked keeps the accounts of the set that next does not have and whose renewal has not ended or waits for the
// vault, and drops those that came back or waited too long. Called by put under o.mu, before the set is replaced.
func (o *stackOps) setAsideLocked(next map[string]*opsAccount, now time.Time) {
	for id, left := range o.left {
		if next[id] != nil || now.Sub(left.since) >= leftAccountKept {
			delete(o.left, id)
		}
	}
	if !o.persistFirst {
		return
	}
	for id, account := range o.accounts {
		if next[id] != nil || (account.pending == nil && !o.tokenCalls.running(id)) {
			continue
		}
		if o.left == nil {
			o.left = map[string]leftAccount{}
		}
		o.left[id] = leftAccount{account: account, since: now}
	}
}

// heldLocked is the account as egress holds it, in the set or aside; nil for none.
func (o *stackOps) heldLocked(id string) *opsAccount {
	if account := o.accounts[id]; account != nil {
		return account
	}
	return o.left[id].account
}

// running reports whether a token call of the account holds its slot.
func (t *tokenCalls) running(accountID string) bool { return len(t.slot(accountID)) > 0 }
