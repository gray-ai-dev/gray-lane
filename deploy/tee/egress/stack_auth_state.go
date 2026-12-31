package main

import (
	"context"
	"net/http"
	"sort"
	"time"
)

// OAuth 401 auth state machine: single owner of an OAuth account's auth state transitions,
// single-flight confirm probe, bounded forced refresh, and held_auth escalation.
//
// Principle: held_auth requires positive evidence that the login is dead; elapsed time, a missing
// test slot, or a rate-limit floor never escalate by themselves.
//
// An isolated vendor 401 enters probe_guard (30 s cool, non-alerting, not unserving) with
// unconfirmedStreak=1 and starts one off-path S44 confirm probe (reusing S44's stackRetestFloor
// and stackTestsMax; cost to the supplier is one small max_tokens=16 test request). Concurrent 401s
// from requests dispatched before the previous counted 401 was observed are treated as one event,
// so a burst never confirms itself. When the 30 s probe_guard cool ends without a probe result,
// state returns to serving with unconfirmedStreak=1 kept; a 2xx clears the streak, while a later
// counted 401 with no 2xx in between confirms (catching low-traffic dead accounts when no probe
// can run). A confirmed 401 enters auth_grace (120 s cool) and nudges a bounded forced refresh at
// most once per account per stackRetestFloor (or enters held_auth immediately when no refresh
// token exists or refresh was already refused). refresh_ok ends auth_grace immediately and returns
// to serving with postRefresh=true (no cool); the next 2xx/probe_ok clears postRefresh, while a
// counted 401 or probe_401 while postRefresh is set enters held_auth. grace_elapsed without
// refresh_ok or refresh_refused ends the cool and returns to serving with unconfirmedStreak=1
// kept, never held_auth.

const (
	// stackOAuthConfirmRule is the 30 s probe-guard cool (non-alerting, steers request failover).
	stackOAuthConfirmRule = "oauth_auth_confirm"
	// stackOAuthGraceRule is the 120 s refresh-grace cool after a confirmed 401.
	stackOAuthGraceRule = "oauth_auth_grace"
	// stackOAuthHoldRule is the indefinite hold after confirmed unrecoverable auth loss.
	stackOAuthHoldRule = "oauth_auth_hold"

	oauthAuthConfirmRest = 30 * time.Second
	oauthAuthGraceRest   = 120 * time.Second
	// oauthAuthWaitRest bounds one rest of an account whose renewed token waits for the vault (restWhileWaitingLocked). A
	// refused call is told its end (Retry-After, until_ms), and a relay may keep to it after the rest has ended early.
	oauthAuthWaitRest = 30 * time.Second
	// oauthAuthGraceCyclesMax bounds consecutive unresolved auth_grace cycles with no 2xx or refresh_ok:
	// 3 separate confirmed 401 episodes with no success in between escalates to held_auth.
	oauthAuthGraceCyclesMax uint8 = 3
)

type authState uint8

const (
	authStateServing authState = iota
	authStateProbeGuard
	authStateAuthGrace
	authStateHeldAuth
)

func (s authState) String() string {
	switch s {
	case authStateServing:
		return "serving"
	case authStateProbeGuard:
		return "probe_guard"
	case authStateAuthGrace:
		return "auth_grace"
	case authStateHeldAuth:
		return "held_auth"
	default:
		return "unknown"
	}
}

var allAuthStates = []authState{
	authStateServing,
	authStateProbeGuard,
	authStateAuthGrace,
	authStateHeldAuth,
}

type authEvent uint8

const (
	authEventUpstream401 authEvent = iota
	authEventUpstream2xx
	authEventProbeOK
	authEventProbe401
	authEventProbeUnavailable
	authEventRefreshOK
	authEventRefreshRefused
	authEventConfirmElapsed
	authEventGraceElapsed
	authEventResign
)

func (e authEvent) String() string {
	switch e {
	case authEventUpstream401:
		return "upstream_401"
	case authEventUpstream2xx:
		return "upstream_2xx"
	case authEventProbeOK:
		return "probe_ok"
	case authEventProbe401:
		return "probe_401"
	case authEventProbeUnavailable:
		return "probe_unavailable"
	case authEventRefreshOK:
		return "refresh_ok"
	case authEventRefreshRefused:
		return "refresh_refused"
	case authEventConfirmElapsed:
		return "confirm_elapsed"
	case authEventGraceElapsed:
		return "grace_elapsed"
	case authEventResign:
		return "resign"
	default:
		return "unknown"
	}
}

var allAuthEvents = []authEvent{
	authEventUpstream401,
	authEventUpstream2xx,
	authEventProbeOK,
	authEventProbe401,
	authEventProbeUnavailable,
	authEventRefreshOK,
	authEventRefreshRefused,
	authEventConfirmElapsed,
	authEventGraceElapsed,
	authEventResign,
}

type authEntryAction uint8

const (
	authEntryNone authEntryAction = iota
	authEntryClear
	authEntryProbeGuard
	authEntryAuthGrace
	authEntryHeldAuth
)

// authInput holds the pure guard inputs evaluated under lock before calling stepAuthState.
type authInput struct {
	hasRefreshToken   bool
	refreshRefused    bool
	probeInFlight     bool
	canStartProbe     bool
	canForceRefresh   bool
	postRefresh       bool
	unconfirmedStreak uint8
	graceCycles       uint8
	counted401        bool
}

// authAction is the pure transition output from stepAuthState; zero I/O or lock operations.
type authAction struct {
	next              authState
	entry             authEntryAction
	postRefresh       bool
	unconfirmedStreak uint8
	graceCycles       uint8
	recordCounted401  bool
	startConfirmProbe bool
	forceRefresh      bool
	markRejected      bool
	clearRejected     bool
	clearRefused      bool
	recordRefused     bool
	forbidden         bool
}

func keepStreak(n uint8) uint8 {
	if n == 0 {
		return 1
	}
	return n
}

// confirmOrHold resolves a confirmed 401 into either auth_grace (when refresh can still heal)
// or held_auth (when refresh is absent or already refused).
func confirmOrHold(in authInput) authAction {
	if in.hasRefreshToken && !in.refreshRefused {
		return authAction{
			next:              authStateAuthGrace,
			entry:             authEntryAuthGrace,
			unconfirmedStreak: 1,
			graceCycles:       in.graceCycles,
			forceRefresh:      in.canForceRefresh,
		}
	}
	return authAction{
		next:         authStateHeldAuth,
		entry:        authEntryHeldAuth,
		markRejected: true,
	}
}

// authTransitionTable is the explicit total transition table over all 4 states x 10 events.
var authTransitionTable = [4][10]func(authInput) authAction{
	authStateServing: {
		authEventUpstream401: func(in authInput) authAction {
			if !in.counted401 {
				return authAction{next: authStateServing, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak, graceCycles: in.graceCycles}
			}
			if in.postRefresh || in.refreshRefused {
				return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, markRejected: true, recordCounted401: true}
			}
			if in.unconfirmedStreak >= 1 {
				act := confirmOrHold(in)
				act.recordCounted401 = true
				return act
			}
			return authAction{
				next:              authStateProbeGuard,
				entry:             authEntryProbeGuard,
				unconfirmedStreak: 1,
				graceCycles:       in.graceCycles,
				recordCounted401:  true,
				startConfirmProbe: !in.probeInFlight && in.canStartProbe,
			}
		},
		authEventUpstream2xx: func(authInput) authAction {
			return authAction{next: authStateServing}
		},
		authEventProbeOK: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear}
		},
		authEventProbe401: func(in authInput) authAction {
			if in.postRefresh || in.refreshRefused {
				return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, markRejected: true}
			}
			return confirmOrHold(in)
		},
		authEventProbeUnavailable: func(in authInput) authAction {
			return authAction{next: authStateServing, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak, graceCycles: in.graceCycles, forbidden: true}
		},
		authEventRefreshOK: func(in authInput) authAction {
			return authAction{next: authStateServing, clearRefused: true, clearRejected: true, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak}
		},
		authEventRefreshRefused: func(in authInput) authAction {
			return authAction{next: authStateServing, recordRefused: true, markRejected: true, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak, graceCycles: in.graceCycles}
		},
		authEventConfirmElapsed: func(in authInput) authAction {
			return authAction{next: authStateServing, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak, graceCycles: in.graceCycles, forbidden: true}
		},
		authEventGraceElapsed: func(in authInput) authAction {
			return authAction{next: authStateServing, postRefresh: in.postRefresh, unconfirmedStreak: in.unconfirmedStreak, graceCycles: in.graceCycles, forbidden: true}
		},
		authEventResign: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
	},
	authStateProbeGuard: {
		authEventUpstream401: func(in authInput) authAction {
			if !in.counted401 || in.probeInFlight {
				return authAction{next: authStateProbeGuard, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles}
			}
			act := confirmOrHold(in)
			act.recordCounted401 = true
			return act
		},
		authEventUpstream2xx: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear}
		},
		authEventProbeOK: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear}
		},
		authEventProbe401: func(in authInput) authAction {
			return confirmOrHold(in)
		},
		authEventProbeUnavailable: func(in authInput) authAction {
			return authAction{next: authStateProbeGuard, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles}
		},
		authEventRefreshOK: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
		authEventRefreshRefused: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, recordRefused: true, markRejected: true}
		},
		authEventConfirmElapsed: func(in authInput) authAction {
			// The 30 s probe_guard cool ends without a probe result: return to serving with streak=1 kept
			// so a later counted 401 with no 2xx in between still confirms.
			return authAction{next: authStateServing, entry: authEntryClear, unconfirmedStreak: 1, graceCycles: in.graceCycles}
		},
		authEventGraceElapsed: func(in authInput) authAction {
			return authAction{next: authStateProbeGuard, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles, forbidden: true}
		},
		authEventResign: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
	},
	authStateAuthGrace: {
		authEventUpstream401: func(in authInput) authAction {
			return authAction{next: authStateAuthGrace, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles}
		},
		authEventUpstream2xx: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear}
		},
		authEventProbeOK: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRejected: true}
		},
		authEventProbe401: func(in authInput) authAction {
			if in.postRefresh || in.refreshRefused || !in.hasRefreshToken {
				return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, markRejected: true}
			}
			return authAction{next: authStateAuthGrace, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles}
		},
		authEventProbeUnavailable: func(in authInput) authAction {
			return authAction{next: authStateAuthGrace, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles, forbidden: true}
		},
		authEventRefreshOK: func(authInput) authAction {
			// A successful refresh ends auth_grace immediately and returns to serving with postRefresh=true:
			// the next 2xx clears postRefresh; the next counted 401 or probe_401 enters held_auth.
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, postRefresh: true}
		},
		authEventRefreshRefused: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, recordRefused: true, markRejected: true}
		},
		authEventConfirmElapsed: func(in authInput) authAction {
			return authAction{next: authStateAuthGrace, postRefresh: in.postRefresh, unconfirmedStreak: keepStreak(in.unconfirmedStreak), graceCycles: in.graceCycles, forbidden: true}
		},
		authEventGraceElapsed: func(in authInput) authAction {
			// Elapsed grace without refresh_ok or refresh_refused increments graceCycles. One or two cycles
			// return to serving with streak=1 kept; reaching oauthAuthGraceCyclesMax (3 separate confirmed 401
			// episodes with no 2xx or refresh_ok between them) escalates to held_auth.
			nextCycles := in.graceCycles + 1
			if nextCycles >= oauthAuthGraceCyclesMax {
				return authAction{next: authStateHeldAuth, entry: authEntryHeldAuth, markRejected: true}
			}
			return authAction{next: authStateServing, entry: authEntryClear, unconfirmedStreak: 1, graceCycles: nextCycles}
		},
		authEventResign: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
	},
	authStateHeldAuth: {
		authEventUpstream401: func(authInput) authAction {
			return authAction{next: authStateHeldAuth}
		},
		authEventUpstream2xx: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, forbidden: true}
		},
		authEventProbeOK: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
		authEventProbe401: func(authInput) authAction {
			return authAction{next: authStateHeldAuth}
		},
		authEventProbeUnavailable: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, forbidden: true}
		},
		authEventRefreshOK: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, clearRefused: true}
		},
		authEventRefreshRefused: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, recordRefused: true}
		},
		authEventConfirmElapsed: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, forbidden: true}
		},
		authEventGraceElapsed: func(authInput) authAction {
			return authAction{next: authStateHeldAuth, forbidden: true}
		},
		authEventResign: func(authInput) authAction {
			return authAction{next: authStateServing, entry: authEntryClear, clearRefused: true, clearRejected: true}
		},
	},
}

// stepAuthState is the single pure transition function for an OAuth account's auth state.
func stepAuthState(cur authState, ev authEvent, in authInput) authAction {
	if int(cur) >= len(authTransitionTable) || int(ev) >= len(authTransitionTable[0]) {
		return authAction{next: cur, forbidden: true}
	}
	return authTransitionTable[cur][ev](in)
}

// obsSource distinguishes relay traffic from confirm probes, post-refresh retests, and manual S44 tests.
type obsSource uint8

const (
	obsSourceRelay obsSource = iota
	obsSourceManualTest
	obsSourceRetest
	obsSourceConfirmProbe
)

// accountAuthState tracks one OAuth account's auth state and single-flight floor marks under stackHealth.mu.
type accountAuthState struct {
	state               authState
	postRefresh         bool
	unconfirmedStreak   uint8
	graceCycles         uint8
	probeInFlight       bool
	lastCounted401At    time.Time
	lastRefreshAt       time.Time
	lastConfirmProbeAt  time.Time
	lastForcedRefreshAt time.Time
	vendorCode          string
	credHash            string
	credGen             uint64
}

// authEffect carries post-unlock side effects out of stackHealth so stackHealth.mu remains a strict leaf lock.
type authEffect struct {
	accountID         string
	startConfirmProbe bool
	forceRefresh      bool
	markRejected      bool
	restoreRejected   bool
	clearRejected     bool
	// refusal is what the vendor said of the token credHash is of (stackAuthRefusals), "" for none.
	// held: the account was held already.
	refusal  string
	credHash string
	held     bool
}

func (e authEffect) any() bool {
	return e.refusal != "" || e.startConfirmProbe || e.forceRefresh || e.markRejected || e.restoreRejected || e.clearRejected
}

// authAccountCaps is read from stackOps before acquiring stackHealth.mu.
type authAccountCaps struct {
	hasRefresh bool
	canProbe   bool
}

func isOAuthAuth401(o stackObservation) bool {
	if o.credentialType != "oauth_access_token" || o.status != http.StatusUnauthorized {
		return false
	}
	return o.answer.class == classAuth || o.answer.vendorCode == codeTokenRevoked
}

// refusalOf is what an answer says of its account's OAuth token when it is a 401, or a 403 of a revoked token, else "".
func refusalOf(o stackObservation) string {
	if o.credentialType != "oauth_access_token" {
		return ""
	}
	if o.status == http.StatusUnauthorized && o.answer.fields.refusal == "" {
		return refusalOther
	}
	return o.answer.fields.refusal
}

// replacedToken reports whether hash is of another token than the account's newest: what the vendor said of such a token
// says nothing of the one in use. False when either is not known. Caller holds h.mu.
func (h *stackHealth) replacedToken(account, hash string) bool {
	current := h.currentTokens[account]
	return hash != "" && current != "" && hash != current
}

// noteToken keeps the credential_sha256 of an account's newest access token ("": not known), and whether that token waits
// for the vault. Once it does not, the rest that a 401 of the token before gave the account ends (restWhileWaitingLocked).
func (h *stackHealth) noteToken(account, hash string, waits bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.noteTokenLocked(account, hash, waits)
}

func (h *stackHealth) noteTokenLocked(account, hash string, waits bool) {
	if hash == "" {
		delete(h.currentTokens, account)
	} else {
		if h.currentTokens == nil {
			h.currentTokens = map[string]string{}
		}
		h.currentTokens[account] = hash
	}
	if waits {
		if h.tokenWaits == nil {
			h.tokenWaits = map[string]bool{}
		}
		h.tokenWaits[account] = true
		return
	}
	delete(h.tokenWaits, account)
	key := coolingKey{account, ""}
	if entry := h.entries[key]; entry != nil && entry.waits {
		h.deleteEntryLocked(key)
	}
}

// forgetTokens drops what is known of the tokens of every account that is not kept.
func (h *stackHealth) forgetTokens(kept map[string]*opsAccount) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.currentTokens {
		if kept[id] == nil {
			h.noteTokenLocked(id, "", false)
		}
	}
	for id := range h.tokenWaits {
		if kept[id] == nil {
			h.noteTokenLocked(id, "", false)
		}
	}
}

// restWhileWaitingLocked rests an account whose renewed token waits for the vault, after a 401 of the token before: until
// the vault has it, calls can only use the one the vendor has replaced. The rest ends when the new token is in use
// (noteToken), or after oauthAuthWaitRest, when the next 401 begins another. It is under the confirm rest's rule, which
// opens no alert, and touches no state: no strike, no test, no renewal. Caller holds h.mu.
func (h *stackHealth) restWhileWaitingLocked(o stackObservation, now time.Time) (full bool) {
	if !h.tokenWaits[o.account] || o.source != obsSourceRelay {
		return false
	}
	nowMS := now.UnixMilli()
	if entry := h.entries[coolingKey{o.account, ""}]; entry != nil && !entry.ended(nowMS) {
		return false
	}
	return h.makeEntryLocked(&coolingEntry{
		kind:       coolingCool,
		untilMS:    nowMS + oauthAuthWaitRest.Milliseconds(),
		ruleID:     stackOAuthConfirmRule,
		class:      classAuth,
		vendorCode: o.answer.vendorCode,
		clears:     coolingClears{credential: true, test: true},
		waits:      true,
	}, o, "account", nowMS)
}

// opsHealth is the health state the account set reports to; nil without one.
func (o *stackOps) opsHealth() *stackHealth {
	if o.srv == nil || o.srv.stack == nil {
		return nil
	}
	return o.srv.stack.health
}

// noteTokenLocked tells the health state the account's newest access token: the pending family's while one waits for the
// lane (the vendor has replaced the installed one already), else the installed one's. Called under o.mu wherever either
// changes, before anything else is told of the change (h.mu is a leaf lock).
func (o *stackOps) noteTokenLocked(account *opsAccount) {
	h := o.opsHealth()
	if h == nil {
		return
	}
	family := account.pending
	if family == nil {
		family = &opsToken{access: currentAccessToken(account)}
	}
	hash := ""
	if credential, ok := retestCredential(account, family); ok {
		hash = tokenHash(account.vendor, credential)
	}
	h.noteToken(account.id, hash, account.pending != nil)
}

// tokenHash is the credential_sha256 (stackCredential) of a relay call to the vendor with this credential.
func tokenHash(vendor string, credential http.Header) string {
	rt, known := routeNamed(stackVendors[vendor])
	if !known {
		return ""
	}
	hash, _ := stackCredential(rt, credential.Clone())
	return hash
}

func isAuthRuleID(ruleID string) bool {
	return ruleID == stackOAuthConfirmRule || ruleID == stackOAuthGraceRule || ruleID == stackOAuthHoldRule || ruleID == stackOAuthAuthRule
}

func (h *stackHealth) authStateLocked(account string) *accountAuthState {
	if h.auth == nil {
		h.auth = map[string]*accountAuthState{}
	}
	st := h.auth[account]
	if st == nil {
		st = &accountAuthState{state: authStateServing}
		h.auth[account] = st
	}
	return st
}

func (h *stackHealth) capsFor(account string) authAccountCaps {
	if h.authCaps != nil {
		return h.authCaps(account)
	}
	return authAccountCaps{}
}

func (h *stackHealth) dispatchAuthEffects(effects []authEffect) {
	if len(effects) == 0 || h.onAuth == nil {
		return
	}
	h.onAuth(effects)
}

func (h *stackHealth) applyAuthActionLocked(account string, st *accountAuthState, act authAction, o stackObservation, now time.Time) (full bool, eff authEffect) {
	nowMS := now.UnixMilli()
	wasPostRefresh := st.postRefresh
	st.state = act.next
	st.postRefresh = act.postRefresh
	st.unconfirmedStreak = act.unconfirmedStreak
	st.graceCycles = act.graceCycles
	if act.recordCounted401 {
		st.lastCounted401At = now
	}
	if !wasPostRefresh && act.postRefresh {
		st.lastRefreshAt = now
		st.lastCounted401At = time.Time{}
	}
	if act.next == authStateServing && !act.postRefresh && act.unconfirmedStreak == 0 {
		st.lastCounted401At = time.Time{}
		st.lastRefreshAt = time.Time{}
	}
	if act.recordRefused {
		if h.refusedRefresh == nil {
			h.refusedRefresh = map[string]bool{}
		}
		h.refusedRefresh[account] = true
	}
	if act.clearRefused {
		delete(h.refusedRefresh, account)
	}
	if act.startConfirmProbe {
		st.probeInFlight = true
		st.lastConfirmProbeAt = now
	}
	if act.forceRefresh {
		st.lastForcedRefreshAt = now
	}
	if o.answer.vendorCode != "" {
		st.vendorCode = o.answer.vendorCode
	}
	// A post-refresh S44 retest uses a token-proxy access token whose hash differs from the sealed
	// table credential in h.tableHashes; keep the table's credHash so makeEntryLocked binds the hold
	// to the current table entry (and a future accounts push still clears it via tableChangedLocked).
	if o.credHash != "" && o.source != obsSourceRetest {
		st.credHash = o.credHash
	}
	if o.credGen > 0 {
		st.credGen = o.credGen
	}
	credHash := st.credHash
	if credHash == "" {
		if hashes := h.tableHashes[account]; len(hashes) == 1 {
			credHash = hashes[0]
		}
	}
	vendorCode := st.vendorCode
	if vendorCode == "" {
		vendorCode = codeOther
	}
	obs := stackObservation{
		account:        account,
		credentialType: "oauth_access_token",
		credHash:       credHash,
		credGen:        st.credGen,
	}
	clears := coolingClears{credential: true, test: true}
	switch act.entry {
	case authEntryClear:
		key := coolingKey{account, ""}
		if existing := h.entries[key]; existing != nil && isAuthRuleID(existing.ruleID) {
			h.deleteEntryLocked(key)
		}
	case authEntryProbeGuard:
		entry := &coolingEntry{
			kind:       coolingCool,
			untilMS:    nowMS + oauthAuthConfirmRest.Milliseconds(),
			ruleID:     stackOAuthConfirmRule,
			class:      classAuth,
			vendorCode: vendorCode,
			clears:     clears,
		}
		full = h.makeEntryLocked(entry, obs, "account", nowMS)
	case authEntryAuthGrace:
		entry := &coolingEntry{
			kind:       coolingCool,
			untilMS:    nowMS + oauthAuthGraceRest.Milliseconds(),
			ruleID:     stackOAuthGraceRule,
			class:      classAuth,
			vendorCode: vendorCode,
			clears:     clears,
		}
		full = h.makeEntryLocked(entry, obs, "account", nowMS)
	case authEntryHeldAuth:
		key := coolingKey{account, ""}
		entry := &coolingEntry{
			kind:       coolingHold,
			ruleID:     stackOAuthHoldRule,
			class:      classAuth,
			vendorCode: vendorCode,
			clears:     clears,
		}
		if existing := h.entries[key]; existing != nil && isAuthRuleID(existing.ruleID) {
			// Escalate in place so credHash, credGen, observed, and gen are preserved.
			entry.account = account
			entry.credHash = existing.credHash
			entry.credGen = existing.credGen
			entry.gen = existing.gen
			entry.observed = existing.observed
			entry.setMS = nowMS
			h.entries[key] = entry
		} else {
			full = h.makeEntryLocked(entry, obs, "account", nowMS)
		}
	}
	eff = authEffect{
		accountID:         account,
		startConfirmProbe: act.startConfirmProbe,
		forceRefresh:      act.forceRefresh,
		markRejected:      act.markRejected,
		clearRejected:     act.clearRejected,
	}
	return full, eff
}

func (h *stackHealth) authInputLocked(account string, st *accountAuthState, caps authAccountCaps, postRefresh bool, dispatchedAt, now time.Time) authInput {
	canProbe := caps.canProbe && (st.lastConfirmProbeAt.IsZero() || now.Sub(st.lastConfirmProbeAt) >= stackRetestFloor)
	canForceRefresh := st.lastForcedRefreshAt.IsZero() || now.Sub(st.lastForcedRefreshAt) >= stackRetestFloor
	effectivePostRefresh := st.postRefresh || postRefresh
	// Counting rule: a 401 counts only if its request was dispatched after the previous counted 401
	// was observed (and, after refresh_ok, after the renewal completed so stale in-flight 401s on the
	// old token never trip postRefresh).
	if dispatchedAt.IsZero() {
		dispatchedAt = now
	}
	counted401 := true
	if !st.lastCounted401At.IsZero() && !dispatchedAt.After(st.lastCounted401At) {
		counted401 = false
	}
	if effectivePostRefresh && !st.lastRefreshAt.IsZero() && !dispatchedAt.After(st.lastRefreshAt) {
		counted401 = false
	}
	return authInput{
		hasRefreshToken:   caps.hasRefresh,
		refreshRefused:    h.refusedRefresh[account],
		probeInFlight:     st.probeInFlight,
		canStartProbe:     canProbe,
		canForceRefresh:   canForceRefresh,
		postRefresh:       effectivePostRefresh,
		unconfirmedStreak: st.unconfirmedStreak,
		graceCycles:       st.graceCycles,
		counted401:        counted401,
	}
}

// observeOAuthAuthLocked routes OAuth 401 and relay 2xx observations through stepAuthState.
// S44 tests only emit probe_ok once the full stream passes (testPassed), never on 2xx headers alone.
// Caller holds h.mu.
func (h *stackHealth) observeOAuthAuthLocked(o stackObservation, caps authAccountCaps, now time.Time) (handled, full bool, eff authEffect) {
	if o.source == obsSourceConfirmProbe {
		// Confirm probes report their outcome explicitly via onAuthProbeResult / testPassed.
		return isOAuthAuth401(o), false, authEffect{}
	}
	if o.credentialType == "oauth_access_token" && o.status >= 200 && o.status <= 299 {
		if o.source != obsSourceRelay {
			return false, false, authEffect{}
		}
		st := h.auth[o.account]
		if st == nil || (st.state == authStateServing && !st.postRefresh && st.unconfirmedStreak == 0 && st.graceCycles == 0) {
			return false, false, authEffect{}
		}
		act := stepAuthState(st.state, authEventUpstream2xx, h.authInputLocked(o.account, st, caps, false, o.dispatchedAt, now))
		full, eff = h.applyAuthActionLocked(o.account, st, act, o, now)
		return false, full, eff
	}
	if !isOAuthAuth401(o) {
		return false, false, authEffect{}
	}
	if h.replacedToken(o.account, o.credHash) {
		// A relay calls with the token before a renewal until it has fetched the new one: no strike, no test, no renewal,
		// and no rest unless the new one cannot be used yet.
		return true, h.restWhileWaitingLocked(o, now), authEffect{}
	}
	st := h.authStateLocked(o.account)
	ev := authEventUpstream401
	if o.source == obsSourceManualTest || o.source == obsSourceRetest {
		ev = authEventProbe401
	}
	in := h.authInputLocked(o.account, st, caps, o.source == obsSourceRetest, o.dispatchedAt, now)
	act := stepAuthState(st.state, ev, in)
	full, eff = h.applyAuthActionLocked(o.account, st, act, o, now)
	return true, full, eff
}

// authProbeOKLocked transitions an account's auth state on a passing S44 test (testPassed).
// Caller holds h.mu.
func (h *stackHealth) authProbeOKLocked(account string, now time.Time) authEffect {
	st := h.auth[account]
	if st == nil {
		return authEffect{}
	}
	act := stepAuthState(st.state, authEventProbeOK, authInput{postRefresh: st.postRefresh, unconfirmedStreak: st.unconfirmedStreak})
	_, eff := h.applyAuthActionLocked(account, st, act, stackObservation{account: account}, now)
	return eff
}

// finishConfirmProbeOK clears single-flight probeInFlight after a passing confirm probe whose
// testPassed already delivered authEventProbeOK.
func (h *stackHealth) finishConfirmProbeOK(account string) {
	h.mu.Lock()
	if st := h.auth[account]; st != nil {
		st.probeInFlight = false
	}
	h.mu.Unlock()
}

// onAuthProbeResult delivers the outcome of a confirm probe or post-refresh retest through stepAuthState. credHash is the
// credential_sha256 the probe was sent with ("" for none sent): the result of a token replaced since changes nothing.
func (h *stackHealth) onAuthProbeResult(account string, ev authEvent, vendorCode, credHash string, postRefresh bool) {
	now := h.now()
	caps := h.capsFor(account)
	h.mu.Lock()
	st := h.authStateLocked(account)
	if !postRefresh {
		st.probeInFlight = false
	}
	if h.mode == coolingOff || h.replacedToken(account, credHash) {
		h.mu.Unlock()
		return
	}
	in := h.authInputLocked(account, st, caps, postRefresh, now, now)
	act := stepAuthState(st.state, ev, in)
	o := stackObservation{account: account, credentialType: "oauth_access_token", answer: stackVendorAnswer{vendorCode: vendorCode}}
	_, eff := h.applyAuthActionLocked(account, st, act, o, now)
	h.mu.Unlock()
	if eff.any() {
		h.dispatchAuthEffects([]authEffect{eff})
	}
}

// expireAuthEntryLocked steps an expired probe_guard or auth_grace cool through stepAuthState so
// accountAuthState always matches the live cooling entries (returning to serving with streak=1).
// Caller holds h.mu.
func (h *stackHealth) expireAuthEntryLocked(key coolingKey, entry *coolingEntry, now time.Time) (handled bool, eff authEffect) {
	if key.model != "" || entry == nil || entry.waits || !entry.ended(now.UnixMilli()) {
		return false, authEffect{}
	}
	var cur authState
	var ev authEvent
	switch entry.ruleID {
	case stackOAuthConfirmRule:
		cur, ev = authStateProbeGuard, authEventConfirmElapsed
	case stackOAuthGraceRule:
		cur, ev = authStateAuthGrace, authEventGraceElapsed
	default:
		return false, authEffect{}
	}
	st := h.authStateLocked(key.account)
	if st.state != cur {
		st.state = cur
	}
	act := stepAuthState(st.state, ev, authInput{postRefresh: st.postRefresh, unconfirmedStreak: st.unconfirmedStreak, graceCycles: st.graceCycles})
	_, eff = h.applyAuthActionLocked(key.account, st, act, stackObservation{
		account:        key.account,
		credentialType: "oauth_access_token",
		credHash:       entry.credHash,
		credGen:        entry.credGen,
		answer:         stackVendorAnswer{vendorCode: entry.vendorCode},
	}, now)
	return true, eff
}

// restoreAuthEntryLocked reconstructs accountAuthState when putCooling restores an auth entry after egress restart.
// Caller holds h.mu.
func (h *stackHealth) restoreAuthEntryLocked(entry *coolingEntry) (eff authEffect) {
	if entry == nil || entry.model != "" {
		return authEffect{}
	}
	switch entry.ruleID {
	case stackOAuthConfirmRule:
		st := h.authStateLocked(entry.account)
		st.state = authStateProbeGuard
		st.unconfirmedStreak = 1
		st.vendorCode, st.credHash, st.credGen = entry.vendorCode, entry.credHash, entry.credGen
	case stackOAuthGraceRule:
		st := h.authStateLocked(entry.account)
		st.state = authStateAuthGrace
		st.unconfirmedStreak = 1
		st.vendorCode, st.credHash, st.credGen = entry.vendorCode, entry.credHash, entry.credGen
	case stackOAuthHoldRule:
		st := h.authStateLocked(entry.account)
		st.state = authStateHeldAuth
		st.vendorCode, st.credHash, st.credGen = entry.vendorCode, entry.credHash, entry.credGen
		return authEffect{accountID: entry.account, restoreRejected: true}
	}
	return authEffect{}
}

// authResignLocked resets an account's auth state on credential replacement/re-sign via stepAuthState.
// Caller holds h.mu.
func (h *stackHealth) authResignLocked(account string, now time.Time) authEffect {
	st := h.auth[account]
	if st == nil {
		delete(h.refusedRefresh, account)
		return authEffect{}
	}
	st.probeInFlight = false
	act := stepAuthState(st.state, authEventResign, authInput{})
	_, eff := h.applyAuthActionLocked(account, st, act, stackObservation{account: account}, now)
	return eff
}

// ------------------------------------------------------------------------------------------- server / ops wiring

// forcedRefreshMark asks for one early renewal of the credential it was set on: seq is that of the family egress holds,
// 0 for every credential that came with a push, so a push that replaces the credential drops the mark (stackOps.put).
type forcedRefreshMark struct {
	seq uint64
	at  time.Time
}

func currentTokenSeq(account *opsAccount) uint64 {
	if account != nil && account.token != nil {
		return account.token.seq
	}
	return 0
}

func currentAccessToken(account *opsAccount) string {
	if account == nil {
		return ""
	}
	if account.token != nil && account.token.access != "" {
		return account.token.access
	}
	return account.fields["access_token"]
}

func (o *stackOps) accountAuthCaps(accountID string) authAccountCaps {
	o.mu.Lock()
	defer o.mu.Unlock()
	account := o.accounts[accountID]
	if account == nil {
		return authAccountCaps{}
	}
	canProbe := retestProtocol(account.vendor, account.credentialType) != "" && currentAccessToken(account) != ""
	return authAccountCaps{
		hasRefresh: hasRefreshToken(account),
		canProbe:   canProbe,
	}
}

func (o *stackOps) setForcedRefresh(accountID string, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	account := o.accounts[accountID]
	if account == nil || !hasRefreshToken(account) {
		return
	}
	if o.forcedRefresh == nil {
		o.forcedRefresh = map[string]forcedRefreshMark{}
	}
	if last, ok := o.forcedRefresh[accountID]; ok && now.Sub(last.at) < stackRetestFloor {
		return
	}
	o.forcedRefresh[accountID] = forcedRefreshMark{seq: currentTokenSeq(account), at: now}
}

// applyAuthRejection records an auth-hold login rejection (or restores/clears it) on account,
// persisting sign-in failure telemetry to sign-in-records.json after releasing o.mu.
func (o *stackOps) applyAuthRejection(accountID string, markRejected, restoreRejected, clearRejected bool, now time.Time) {
	if !markRejected && !restoreRejected && !clearRejected {
		return
	}
	var saveSignIn bool
	o.mu.Lock()
	account := o.accounts[accountID]
	if account != nil {
		switch {
		case markRejected:
			alreadyRejected := account.rejected
			account.rejected = true
			if !alreadyRejected {
				if l := account.login; l != nil {
					if l.failures < loginPacingFailuresMax {
						l.failures++
					}
					l.last = &loginOutcome{outcome: "failed", code: loginCodeVendorRejected, at: now}
				} else if subscriptionAccount(account) && o.srv != nil && o.srv.signIn != nil {
					o.srv.signIn.recordFailureMem(accountID, loginCodeVendorRejected, now)
					saveSignIn = true
				}
			}
		case restoreRejected:
			account.rejected = true
		case clearRejected:
			account.rejected = false
		}
	}
	o.mu.Unlock()
	if saveSignIn && o.srv != nil && o.srv.signIn != nil {
		o.srv.signIn.saveRecords()
	}
}

// applyAuthEffects executes side effects produced by stackHealth after releasing stackHealth.mu.
func (s *server) applyAuthEffects(effects []authEffect) {
	if s == nil || s.ops == nil {
		return
	}
	now := s.stack.now()
	for _, eff := range effects {
		if eff.refusal != "" {
			s.ops.noteAuthRefusal(eff.accountID, eff.refusal, eff.credHash, eff.held)
		}
		if eff.forceRefresh {
			s.ops.setForcedRefresh(eff.accountID, now)
		}
		if eff.markRejected || eff.restoreRejected || eff.clearRejected {
			s.ops.applyAuthRejection(eff.accountID, eff.markRejected, eff.restoreRejected, eff.clearRejected, now)
		}
		if eff.startConfirmProbe {
			id := eff.accountID
			s.ops.wg.Go(func() {
				s.confirmAuth401(id)
			})
		}
	}
}

// confirmAuth401 runs one bounded off-path S44 account test to confirm whether an OAuth account's
// first 401 reflects a dead login or a transient one-off. Cost to the supplier: one small S44 test
// request (max 16 output tokens). Single-flight and rate-limited by stackRetestFloor and stackTestsMax.
func (s *server) confirmAuth401(accountID string) {
	st := s.stack
	resolved := false
	var answer *accountTestAnswer
	defer func() {
		if s.ops != nil {
			s.ops.noteConfirmTest(accountID, answer)
		}
		if !resolved {
			st.health.onAuthProbeResult(accountID, authEventProbeUnavailable, "", "", false)
		}
	}()
	if s.ops == nil || s.ops.stopping.Load() || st.leaseEnded() {
		return
	}
	s.ops.mu.Lock()
	account := s.ops.accounts[accountID]
	if account == nil {
		s.ops.mu.Unlock()
		return
	}
	protocol := retestProtocol(account.vendor, account.credentialType)
	access := currentAccessToken(account)
	var credential http.Header
	ok := false
	if protocol != "" && access != "" {
		credential, ok = retestCredential(account, &opsToken{access: access})
	}
	models := append([]string(nil), account.models...)
	vendor, credType := account.vendor, account.credentialType
	s.ops.mu.Unlock()
	if !ok || len(models) == 0 {
		return
	}
	sort.Strings(models)
	model := models[0]
	if model == "" || !validModelID(model) {
		return
	}
	tableAcct, found := st.accountByID(accountID)
	if !found || tableAcct.vendor != vendor {
		return
	}
	tableAcct.credentialType = credType
	if !s.takeTestSlot(func() bool { return s.ops.stopping.Load() || st.leaseEnded() }) {
		s.logRequest(requestLog{Event: stackRetestEvent, Route: stackAccountTestsPath, Error: errStackTestsBusy})
		return
	}
	defer st.testsRunning.Add(-1)
	if st.leaseEnded() {
		return
	}
	answer = s.runAccountTest(context.Background(), accountTest{
		account:    tableAcct,
		protocol:   protocol,
		model:      model,
		credential: credential,
		source:     obsSourceConfirmProbe,
	})
	s.ops.recordTest(accountID, model, answer)
	switch {
	case answer.Outcome == "ok":
		resolved = true
		st.health.finishConfirmProbeOK(accountID)
	case answer.Status != nil && *answer.Status == http.StatusUnauthorized &&
		(answer.Class != nil && *answer.Class == classAuth || answer.VendorCode != nil && *answer.VendorCode == codeTokenRevoked):
		vc := codeOther
		if answer.VendorCode != nil && *answer.VendorCode != "" {
			vc = *answer.VendorCode
		}
		resolved = true
		st.health.onAuthProbeResult(accountID, authEventProbe401, vc, tokenHash(vendor, credential), false)
	}
}
