package main

import (
	"slices"
	"time"
)

// The rest of an account whose proxy is down (2026-12-24: one account's proxy died, 181 calls in a row failed before any
// vendor, and the relay's software picked that account first each time). It is a fixed rule beside the cooling
// document's, as proxy_reset is, and follows the cooling mode.
//
//   - Three calls of an account in a row that its proxy failed (class proxy) rest the account. Only calls that began
//     after the last vendor answer, or after the last rest ended, count.
//   - The rest takes 30, 60, 120, then 300 seconds. At its end egress tries the proxy itself (server.checkProxy: the
//     dial, the tunnel, the vendor's TLS handshake, nothing sent), and the account stays refused while it does. A
//     proxy that passes ends the rest, one that fails starts the next, longer one. No customer's call is the trial.
//   - A passed check does not start the ladder over, since it sends nothing and real calls may still fail. Only a
//     vendor's answer to a call that began since does.
//   - The accounts that serve one vendor and model never all rest: the rest refuses a call only while another of them
//     could take it, which one that does not take the client cannot (stack_clients.go). With none, the account whose rest ends first is let through (letThroughLocked).
//   - Another proxy, or other settings of the same one, ends the rest and forgets the count.
//
// A rest stands beside the entries of the other rules and never takes the place of one: a rate limit that runs under it
// is still there when it ends. The state lives in stackHealth under its lock and goes with the process: egress that
// restarts counts afresh, and a rest of this rule among the entries the entry restores is left out (putCooling), as it
// would have no check to end it.

const (
	// stackProxyDownRule is the rule id of the rest's cooling entry; its class is proxy.
	stackProxyDownRule = "proxy_down"
	// proxyDownFailures is how many calls in a row the proxy must fail. In the seven days before the rule, failures
	// were single, one run of 3, or a dead proxy (runs of 155 and 181).
	proxyDownFailures = 3
	// proxyDownCheckMax is how long past a rest's end its entry may stay for the check: the check's own bound
	// (proxyConnectCap) and some. A check that never reports ends the rest then.
	proxyDownCheckMax = proxyConnectCap + 5*time.Second
)

// proxyDownRests are the rests in order; the last repeats.
var proxyDownRests = [...]time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 300 * time.Second}

// proxyRest is one account's count and rest.
type proxyRest struct {
	// account is its row of the account table: the proxy the count is of.
	account stackAccount
	// failures in a row, the first of which began at since.
	failures int
	since    time.Time
	// floor: calls that began at or before it say nothing any more.
	floor time.Time
	// step is the next rest's index in proxyDownRests.
	step int
	// entry is the rest, in force until it ends (restingLocked); checkMS is when the proxy is tried.
	entry   *coolingEntry
	checkMS int64
	timer   *time.Timer
}

// sameProxy is whether two rows of an account name the same proxy with the same settings.
func sameProxy(a, b stackAccount) bool {
	if (a.spec == nil) != (b.spec == nil) || !equalText(a.proxyID, b.proxyID) {
		return false
	}
	return a.spec == nil || (a.spec.kind == b.spec.kind && a.spec.host == b.spec.host && a.spec.port == b.spec.port &&
		equalText(a.spec.username, b.spec.username) && equalText(a.spec.password, b.spec.password))
}

func equalText(a, b *string) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// proxyRecordLocked is the account's record, made when it has none; nil when the account is not in the table or has no
// proxy.
func (h *stackHealth) proxyRecordLocked(account string) *proxyRest {
	if r := h.proxyRests[account]; r != nil {
		return r
	}
	row, listed := h.table[account]
	if !listed || row.spec == nil {
		return nil
	}
	r := &proxyRest{account: row}
	h.proxyRests[account] = r
	return r
}

// proxyFailed counts a call of account, begun at begun, that its proxy failed, and rests the account at the third in a
// row.
func (h *stackHealth) proxyFailed(account stackAccount, begun time.Time) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.proxyRecordLocked(account.id)
	if h.mode == coolingOff || r == nil || !sameProxy(r.account, account) || restingLocked(r, now.UnixMilli()) || !begun.After(r.floor) {
		return
	}
	if r.failures == 0 || begun.Before(r.since) {
		r.since = begun
	}
	if r.failures++; r.failures >= proxyDownFailures {
		h.restProxyLocked(r, now)
	}
}

// proxyAnsweredLocked takes a vendor's answer to a call of the account, begun at begun (now when unknown: an account
// test): it ends the count, the rest and the ladder, unless the call began before the failures or the rest did. It is
// noted for an account that never failed too, or calls that began before it could rest a proxy that works.
func (h *stackHealth) proxyAnsweredLocked(account string, begun, now time.Time) {
	r := h.proxyRecordLocked(account)
	if r == nil {
		return
	}
	if begun.IsZero() {
		begun = now
	}
	if !begun.After(r.floor) || (r.failures > 0 && begun.Before(r.since)) {
		return
	}
	endRestLocked(r)
	r.failures, r.step, r.floor = 0, 0, now
}

// restingLocked is whether r's rest is in force.
func restingLocked(r *proxyRest, nowMS int64) bool { return r.entry != nil && !r.entry.ended(nowMS) }

// restProxyLocked starts the account's next rest and arms its check.
func (h *stackHealth) restProxyLocked(r *proxyRest, now time.Time) {
	rest := proxyDownRests[min(r.step, len(proxyDownRests)-1)]
	nowMS := now.UnixMilli()
	entry := &coolingEntry{account: r.account.id, kind: coolingCool, untilMS: nowMS + (rest + proxyDownCheckMax).Milliseconds(),
		ruleID: stackProxyDownRule, class: classProxy, vendorCode: codeOther, setMS: nowMS, gen: h.gens[r.account.id], observed: h.mode == coolingObserve}
	r.failures, r.floor, r.step = 0, now, r.step+1
	r.entry, r.checkMS = entry, nowMS+rest.Milliseconds()
	if h.afterFunc != nil {
		r.timer = h.afterFunc(rest, func() { h.tryProxy(r, entry) })
	}
}

// endRestLocked ends r's rest and stops its check.
func endRestLocked(r *proxyRest) {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.entry = nil
}

// clearRestsLocked ends the rests the cooling push clears (S40): of accounts it does not list, and those below their
// account's generation. A cleared account starts over.
func (h *stackHealth) clearRestsLocked() {
	for id, r := range h.proxyRests {
		if gen, listed := h.gens[id]; r.entry != nil && (!listed || r.entry.gen < gen) {
			endRestLocked(r)
			r.failures, r.step = 0, 0
		}
	}
}

// tryProxy is the check at the end of the rest that entry is: it runs outside the lock, and counts for nothing when
// the rest ended meanwhile.
func (h *stackHealth) tryProxy(r *proxyRest, entry *coolingEntry) {
	h.mu.Lock()
	current := r.entry == entry && restingLocked(r, h.now().UnixMilli())
	spec, vendor := r.account.spec, r.account.vendor
	h.mu.Unlock()
	if !current {
		return
	}
	passed := h.checkProxy != nil && h.checkProxy(spec, vendor)
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.entry != entry || !restingLocked(r, now.UnixMilli()) {
		return
	}
	if passed || h.mode == coolingOff {
		endRestLocked(r)
		r.floor = now
		return
	}
	h.restProxyLocked(r, now)
}

// proxyTableLocked takes a new account table: an account that left it, or whose proxy or proxy settings changed, starts
// over.
func (h *stackHealth) proxyTableLocked(accounts map[string]stackAccount) {
	h.table = make(map[string]stackAccount, len(accounts))
	h.groups = map[proxyGroup][]string{}
	for _, account := range accounts {
		h.table[account.id] = account
		all := proxyGroup{vendor: account.vendor}
		h.groups[all] = append(h.groups[all], account.id)
		for i, model := range account.models {
			if model != "" && !slices.Contains(account.models[:i], model) {
				group := proxyGroup{account.vendor, model}
				h.groups[group] = append(h.groups[group], account.id)
			}
		}
	}
	// A row that names no models serves each one that another row names.
	for _, account := range accounts {
		if account.models != nil {
			continue
		}
		for group := range h.groups {
			if group.vendor == account.vendor && group.model != "" {
				h.groups[group] = append(h.groups[group], account.id)
			}
		}
	}
	for id := range h.clientHours {
		if _, listed := h.table[id]; !listed {
			delete(h.clientHours, id)
		}
	}
	for id := range h.refusedLast {
		if _, listed := h.table[id]; !listed {
			delete(h.refusedLast, id)
		}
	}
	for id, r := range h.proxyRests {
		row, listed := h.table[id]
		if !listed || !sameProxy(row, r.account) {
			endRestLocked(r)
			delete(h.proxyRests, id)
			continue
		}
		r.account = row
	}
}

// forgetTable drops the account table's rows, and every count and rest with them.
func (h *stackHealth) forgetTable() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.proxyTableLocked(nil)
}

// proxyGroup names the accounts that could take a call: those of a vendor that serve a model, or all of the vendor's
// when model is empty. stackHealth.groups holds them, made with the table: a list of what every rest refuses asks for
// each model of each account.
type proxyGroup struct{ vendor, model string }

// proxyGroupLocked is the group of a call for model. A row that names no models serves every one, one with an empty list
// none. A model no row lists (a call that names none, or one the relay's software sends though no account is given it)
// could go to any account of the vendor.
func (h *stackHealth) proxyGroupLocked(vendor, model string) proxyGroup {
	if group := (proxyGroup{vendor, model}); len(h.groups[group]) > 0 {
		return group
	}
	return proxyGroup{vendor: vendor}
}

// ruledOutLocked is whether an entry of another rule refuses calls of the account for model now. It changes nothing,
// unlike enforcedLocked.
func (h *stackHealth) ruledOutLocked(account, model string, nowMS int64) bool {
	for _, key := range []coolingKey{{account, ""}, {account, model}} {
		if entry := h.entries[key]; entry != nil && !entry.observed && !entry.ended(nowMS) {
			return true
		}
	}
	return false
}

// enforcedRestLocked is the account's rest when it refuses calls, or nil.
func (h *stackHealth) enforcedRestLocked(account string, nowMS int64) *proxyRest {
	r := h.proxyRests[account]
	if r == nil || h.mode != coolingEnforce || !restingLocked(r, nowMS) || r.entry.observed {
		return nil
	}
	return r
}

// letThroughLocked is the account of group whose rest lets calls for model through: when none of them could take the
// call, the one that only rests for its proxy and whose rest ends first (by id when they end together). None ("") when
// one of them could take it, or every one is refused by another rule or does not take the caller. It looks at each account of the group once.
func (h *stackHealth) letThroughLocked(group proxyGroup, model string, caller stackCaller, nowMS int64) string {
	first := ""
	var firstMS int64
	for _, id := range h.groups[group] {
		h.groupLooks++
		if !h.table[id].takes(caller) || h.ruledOutLocked(id, model, nowMS) {
			continue
		}
		r := h.enforcedRestLocked(id, nowMS)
		if r == nil {
			return ""
		}
		if first == "" || r.checkMS < firstMS || (r.checkMS == firstMS && id < first) {
			first, firstMS = id, r.checkMS
		}
	}
	return first
}

// restRefusalLocked is the rest that refuses a call of the account for model, or nil. It speaks of that model alone,
// since another of the account's may be let through; the container's list says which.
func (h *stackHealth) restRefusalLocked(account, model string, caller stackCaller, nowMS int64) *coolingEntry {
	r := h.enforcedRestLocked(account, nowMS)
	if r == nil || h.letThroughLocked(h.proxyGroupLocked(r.account.vendor, model), model, caller, nowMS) == account {
		return nil
	}
	entry := *r.entry
	entry.model = model
	return &entry
}

// restViewLocked is what the rests refuse now, for the container's list: an account, or its models refused when another
// of them is let through. The list names no client, so an account let through for any is left out of it: egress refuses
// the others itself. Each group is looked at once for each caller its limits tell apart, however many accounts rest.
func (h *stackHealth) restViewLocked(nowMS int64) []coolingKey {
	type call struct {
		group proxyGroup
		model string
	}
	let := map[call][]string{}
	letThrough := func(id, vendor, model string) bool {
		c := call{h.proxyGroupLocked(vendor, model), model}
		ids, known := let[c]
		if !known {
			callers, all := h.callersLocked(c.group)
			if !all {
				// Too many to look at under the lock: none is listed, and egress refuses the calls itself.
				ids = h.groups[c.group]
			}
			for _, caller := range callers {
				if through := h.letThroughLocked(c.group, model, caller, nowMS); through != "" {
					ids = append(ids, through)
				}
			}
			let[c] = ids
		}
		return slices.Contains(ids, id)
	}
	keys := []coolingKey{}
	for id := range h.proxyRests {
		r := h.enforcedRestLocked(id, nowMS)
		if r == nil {
			continue
		}
		if len(r.account.models) == 0 {
			if !letThrough(id, r.account.vendor, "") {
				keys = append(keys, coolingKey{id, ""})
			}
			continue
		}
		refused := []string{}
		all := true
		for _, model := range r.account.models {
			if letThrough(id, r.account.vendor, model) {
				all = false
			} else {
				refused = append(refused, model)
			}
		}
		if all {
			keys = append(keys, coolingKey{id, ""})
			continue
		}
		slices.Sort(refused)
		for _, model := range slices.Compact(refused) {
			keys = append(keys, coolingKey{id, model})
		}
	}
	return keys
}

// proxyResting is whether the account rests for its proxy, let through or not: its next call will likely fail.
func (h *stackHealth) proxyResting(account string) bool {
	nowMS := h.now().UnixMilli()
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.enforcedRestLocked(account, nowMS) != nil
}
