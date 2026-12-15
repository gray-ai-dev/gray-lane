package main

import (
	"context"
	"net/http"
	"sort"
	"time"
)

// A held account retests itself once its token is renewed.
//
// A vendor can revoke an account's access token while its refresh token stays good (ChatGPT answers 401 with
// vendor_code token_revoked). The `restricted` rule then holds the account until a test passes or a new credential
// generation arrives. The relay's program renews the token through egress's token-call proxy, which is not a new
// credential generation, so before this the hold stayed until someone ran a test by hand.
//
// Now, when a proxied token call installs a new token family (stack_login.go installLoginFamilyLocked) on an account
// that holds a cooling entry a test clears, egress runs one S44 account test with the new token. It runs on its own
// goroutine, never on a relay call's path, so a held account's calls still fail over at once as before. Only a
// passing test clears the hold (testPassed), the renewal alone never does, and a failing test applies the rules as a
// relay call does. One test per token family, and at most one per account in stackRetestFloor.

// stackRetestFloor is the least time between two retests of one account.
const stackRetestFloor = 10 * time.Minute

// stackRetestSlotWait bounds how long a retest waits for one of the stackTestsMax test slots.
const stackRetestSlotWait = 2 * time.Minute

// stackRetestEvent is the log event of a retest (closed codes only: no account id, model or credential).
const stackRetestEvent = "stack_retest"

// retestMark is the last retest started for an account: its token family and when.
type retestMark struct {
	seq uint64
	at  time.Time
}

// retestProtocols are the protocols a retest may use, in order: the first one the vendor has a route and a test
// template for.
var retestProtocols = []string{protocolAnthropicMessages, "open_ai_responses", "open_ai_chat"}

// retestProtocol is the protocol a retest of (vendor, credential type) uses, "" when none can be tested.
func retestProtocol(vendor, credentialType string) string {
	for _, protocol := range retestProtocols {
		if _, routed := stackProtocolRoutes[protocol][vendor]; routed && stackOpsTable.op(vendor, credentialType, opTestPrefix+protocol) != nil {
			return protocol
		}
	}
	return ""
}

// retestCredential is the test's credential headers from a token family: false for a credential form a token family
// cannot fill (an api key), or a ChatGPT account without its account id.
func retestCredential(account *opsAccount, family *opsToken) (http.Header, bool) {
	form := stackTestCredentialForms[account.vendor+"/"+account.credentialType]
	if len(form) == 0 || family == nil || family.access == "" {
		return nil, false
	}
	credential := http.Header{}
	for _, name := range form {
		switch name {
		case "authorization":
			credential.Set(name, "Bearer "+family.access)
		case "chatgpt-account-id":
			id := account.fields["chatgpt_account_id"]
			if id == "" {
				return nil, false
			}
			credential.Set(name, id)
		default:
			return nil, false
		}
	}
	for _, values := range credential {
		if !validCredentialValue(values[0]) {
			return nil, false
		}
	}
	return credential, true
}

// retestLocked starts the retest of an account whose new token family was just installed (o.mu held). It only
// gathers what the test needs; whether the account is held, the floor and the test itself run on a goroutine, without
// o.mu.
func (o *stackOps) retestLocked(account *opsAccount, family *opsToken) {
	if o.srv == nil || o.srv.stack == nil || o.srv.stack.health == nil || family == nil {
		return
	}
	protocol := retestProtocol(account.vendor, account.credentialType)
	if protocol == "" {
		return
	}
	credential, ok := retestCredential(account, family)
	if !ok {
		return
	}
	models := append([]string(nil), account.models...)
	sort.Strings(models)
	id, vendor, credentialType, seq := account.id, account.vendor, account.credentialType, family.seq
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		o.srv.retestHeld(id, vendor, credentialType, protocol, models, credential, seq)
	}()
}

// takeRetest records that a retest of the account's token family seq starts now: false when one ran for this family
// already, or one ran less than stackRetestFloor ago.
func (o *stackOps) takeRetest(accountID string, seq uint64, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retests == nil {
		o.retests = map[string]retestMark{}
	}
	if last, ok := o.retests[accountID]; ok && (last.seq == seq || now.Sub(last.at) < stackRetestFloor) {
		return false
	}
	o.retests[accountID] = retestMark{seq: seq, at: now}
	return true
}

// retestModel is the model a retest of a held account uses: the model of a model-scope entry a test clears, else the
// first of the account's models; held is false when no live entry of the account clears on a test.
func (h *stackHealth) retestModel(account string, models []string, nowMS int64) (model string, held bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	keys := make([]coolingKey, 0, len(h.entries))
	for key, entry := range h.entries {
		if key.account == account && entry.clears.test && !entry.ended(nowMS) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return "", false
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].model < keys[j].model })
	for _, key := range keys {
		if key.model != "" {
			return key.model, true
		}
	}
	if len(models) > 0 {
		return models[0], true
	}
	return "", true
}

// accountByID is the table's account with that id (any of its credentials: they share the id, proxy and generation).
func (st *stack) accountByID(id string) (stackAccount, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lease.ended(st.now()) {
		return stackAccount{}, false
	}
	for _, account := range st.accounts {
		if account.id == id {
			return account, true
		}
	}
	return stackAccount{}, false
}

// retestHeld runs the retest of a held account (off every request path): one S44 test with the new token, whose
// pass clears the account's entries that a test clears.
func (s *server) retestHeld(accountID, vendor, credentialType, protocol string, models []string, credential http.Header, seq uint64) {
	st := s.stack
	now := st.now()
	model, held := st.health.retestModel(accountID, models, now.UnixMilli())
	if !held {
		return
	}
	if model == "" || !validModelID(model) {
		s.logRequest(requestLog{Event: stackRetestEvent, Route: stackAccountTestsPath, Error: "retest_no_model"})
		return
	}
	// The table's row gives the proxy and the credential generation; the vendor must be the one the token is for.
	account, ok := st.accountByID(accountID)
	if !ok || account.vendor != vendor || !s.ops.takeRetest(accountID, seq, now) {
		return
	}
	account.credentialType = credentialType
	// The wait ends early when the lease ends or egress stops: the goroutine holds the account's plaintext token
	// (credential), which must not outlive the lease, and shutdown waits for it (stackOps.loop).
	if !s.takeTestSlot(func() bool { return s.ops.stopping.Load() || st.leaseEnded() }) {
		s.logRequest(requestLog{Event: stackRetestEvent, Route: stackAccountTestsPath, Error: errStackTestsBusy})
		return
	}
	defer st.testsRunning.Add(-1)
	if st.leaseEnded() {
		return
	}
	answer := s.runAccountTest(context.Background(), accountTest{account: account, protocol: protocol, model: model, credential: credential})
	// The renewed token was revoked too: the account cannot recover by itself (stack_cooling.go revokedHold).
	if answer.Status != nil && *answer.Status == http.StatusUnauthorized && answer.VendorCode != nil && *answer.VendorCode == codeTokenRevoked {
		st.health.revokedHold(accountID, st.now().UnixMilli())
	}
	s.ops.recordTest(accountID, model, answer)
	entry := requestLog{Event: stackRetestEvent, Route: stackAccountTestsPath, DurationMS: answer.TotalMS}
	if answer.Status != nil {
		entry.Status = *answer.Status
	}
	if answer.Code != nil {
		entry.Error = *answer.Code
	}
	s.logRequest(entry)
}

// takeTestSlot takes one of the stackTestsMax test slots, waiting up to stackRetestSlotWait for one; the caller gives
// it back. It gives up as soon as stop says so, looked at before each wait.
func (s *server) takeTestSlot(stop func() bool) bool {
	st := s.stack
	// Wall time: the wait is real whatever clock the stack reads.
	deadline := time.Now().Add(stackRetestSlotWait)
	for {
		if st.testsRunning.Add(1) <= stackTestsMax {
			return true
		}
		st.testsRunning.Add(-1)
		if stop() || !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}
