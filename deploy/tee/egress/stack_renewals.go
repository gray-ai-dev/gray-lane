package main

import (
	"net/http"
	"strings"
	"time"
)

// What the vendor made of an account's renewals, for the relay's panel (`GET /v1/stack/health`, loginHealth): what the
// closed code of the last exchange (stackLoginCodes) does not tell. Which word the vendor refused a renewal with; how many
// renewals went out and came back without a usable answer; how the last two ended, so that a refusal that follows a lost
// answer (the vendor may hold a newer refresh token than the VM, and the next renewal presents the older one) can be told
// from a sign-in the vendor ended itself; and how the last confirm test ended. Nobody outside the VM can read its logs, so
// this is all that is left when a sign-in is lost. Times are to the hour, and an hour's changes show when it is over
// (renewalRecord).
//
// In memory: an egress that starts again starts from nothing.

// renewalFacts is one account's.
type renewalFacts struct {
	// vendorError is the vendor's word for its first refusal of a renewal, one of stackVendorErrors; "" once a new token
	// or another credential took the refused one's place.
	vendorError string
	// lostAnswers counts the renewals since egress started that the vendor may have carried out without the VM getting
	// the token: no answer, a broken or unreadable one, or an error of the vendor's edge (notTaken).
	lostAnswers uint32
	// last is how the last two renewals ended, the newest second; the zero value for none.
	last [2]vendorCall
	// confirmTest is how the last confirm test (confirmAuth401) ended.
	confirmTest vendorCall
	// authRefusal is what the last 401 of the access token in use said of it (or a 403 that calls it revoked), one of
	// stackAuthRefusals; a held account keeps the one it had. "" once a new token or another credential took its place.
	authRefusal string
}

// vendorCall is how one call to the vendor ended, as the panel is told: status is the vendor's, 0 for no whole answer.
type vendorCall struct {
	result string
	status int
	hourMS int64
}

var (
	stackRenewalResults = []string{callOK, callRefused, callUnanswered, callFailed}
	stackConfirmResults = []string{callOK, callRefused, callFailed, callNotRun}
)

// How a renewal or a confirm test ended (@gray/lane-wire STACK_RENEWAL_RESULTS, STACK_CONFIRM_RESULTS).
const (
	callOK = "ok"
	// callRefused: the vendor refused the refresh token, or the access token.
	callRefused = "refused"
	// callUnanswered: the renewal went out and no token came back, though the vendor may have renewed (lostAnswers).
	callUnanswered = "unanswered"
	// callFailed: any other end; the refresh token is as good as it was, or the test said nothing of the token.
	callFailed = "failed"
	// callNotRun: the confirm test found no slot, model or credential.
	callNotRun = "not_run"
)

// opsVendorCall is a vendorCall on the wire.
type opsVendorCall struct {
	Result string `json:"result"`
	Status *int   `json:"status"`
	HourMS int64  `json:"hour_ms"`
}

func (c vendorCall) wire() opsVendorCall {
	out := opsVendorCall{Result: c.result, HourMS: c.hourMS}
	if c.status >= 100 && c.status <= 599 { // the lane refuses a health answer with any other
		out.Status = &c.status
	}
	return out
}

func (f renewalFacts) tell(view *opsLoginHealth) {
	view.VendorError, view.LostAnswers, view.AuthRefusal = f.vendorError, f.lostAnswers, f.authRefusal
	for _, call := range f.last {
		if call != (vendorCall{}) {
			view.Renewals = append(view.Renewals, call.wire())
		}
	}
	if f.confirmTest != (vendorCall{}) {
		test := f.confirmTest.wire()
		view.ConfirmTest = &test
	}
}

// refused keeps the vendor's word: the first of a credential, which later refusals do not replace.
func (f *renewalFacts) refused(word string) {
	if f.vendorError == "" {
		f.vendorError = word
	}
}

// ended adds a renewal's end.
func (f *renewalFacts) ended(result string, status int, now time.Time) {
	f.last = [2]vendorCall{f.last[1], {result: result, status: status, hourMS: floorHour(now)}}
}

const vendorErrorOther = "other"

// stackVendorErrors is the closed list of words a refused renewal is kept with (@gray/lane-wire STACK_VENDOR_ERRORS):
// RFC 6749 section 5.2's codes, ChatGPT's of a dead refresh token (openai/codex, the token manager's list), and the
// types of Claude's error object. Any other word, or none, is `other`: no text of the vendor's leaves egress.
var stackVendorErrors = []string{
	"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
	"refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated",
	"invalid_request_error", "authentication_error", "permission_error", "not_found_error",
	vendorErrorOther,
}

var vendorErrorWords = setOf(stackVendorErrors...)

// vendorErrorOf reads a refusal's word: `error` as RFC 6749 has it, or the `code`, else the `type`, of an error object.
func vendorErrorOf(answer []byte) string {
	value, _ := answerValue(answer)
	members, _ := value.(map[string]any)
	candidates := []any{members["error"], members["code"]}
	if object, ok := members["error"].(map[string]any); ok {
		candidates = []any{object["code"], object["type"]}
	}
	for _, candidate := range candidates {
		if word, ok := candidate.(string); ok && vendorErrorWords[word] {
			return word
		}
	}
	return vendorErrorOther
}

// What a vendor's 401, or its 403 of a revoked token, said of an access token (@gray/lane-wire STACK_AUTH_REFUSALS).
const (
	refusalRevoked = "revoked"
	refusalExpired = "expired"
	// refusalInvalid: the vendor does not know the token, and says no more.
	refusalInvalid = "invalid"
	refusalOther   = "other"
)

var stackAuthRefusals = []string{refusalRevoked, refusalExpired, refusalInvalid, refusalOther}

// stackRefusalOpenings are the openings of the lower-cased `error.message` of Anthropic's 401 `authentication_error`, and
// the word each stands for. They change nothing but that word; TestStackRefusalsAreBacked names where each is on record.
var stackRefusalOpenings = []struct {
	words, refusal string
	// forbidden: read of a 403 `permission_error` too. Any other 403 speaks of rights, not of the token.
	forbidden bool
}{
	{"oauth access token has been revoked", refusalRevoked, true},
	{"oauth token has been revoked", refusalRevoked, true},
	{"oauth token has been invalidated", refusalRevoked, false},
	{"oauth access token has expired", refusalExpired, false},
	{"oauth token has expired", refusalExpired, false},
	{"invalid authentication credentials", refusalInvalid, false},
	{"invalid bearer token", refusalInvalid, false},
}

// stackRefusalCodes are the codes of ChatGPT's 401 that say the same.
var stackRefusalCodes = map[string]string{
	codeTokenRevoked: refusalRevoked, codeTokenInvalidated: refusalRevoked, "token_expired": refusalExpired,
}

// refusalOfOpening is the word of a listed opening, or "".
func refusalOfOpening(opening string, forbidden bool) string {
	for _, known := range stackRefusalOpenings {
		if (known.forbidden || !forbidden) && strings.HasPrefix(opening, known.words) {
			return known.refusal
		}
	}
	return ""
}

// noteAuthRefusal keeps what the vendor said of the access token of credHash, unless another has taken its place since. A held
// account keeps the word it has, which is of the refusals that led to the hold; it has none when its token was renewed since.
func (o *stackOps) noteAuthRefusal(accountID, refusal, credHash string, held bool) {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.accounts[accountID] == nil {
		return
	}
	if h := o.opsHealth(); h != nil {
		h.mu.Lock()
		replaced := h.replacedToken(accountID, credHash)
		h.mu.Unlock()
		if replaced {
			return
		}
	}
	o.noteRenewalLocked(accountID, now, func(f *renewalFacts) {
		if !held || f.authRefusal == "" {
			f.authRefusal = refusal
		}
	})
}

// notTaken is whether a whole answer without a token says that the vendor did not renew: a 4xx, or its word that it took
// nothing on (503, and 529 of an overloaded Claude). After any other 5xx, a 502 or 504 of the edge above all, the server
// behind it may have rotated the refresh token.
func notTaken(status int) bool {
	return status/100 == 4 || status == http.StatusServiceUnavailable || status == 529
}

// noteFailedRenewal keeps what a renewal that brought no token says of the account: how it ended, the vendor's word when
// it refused the refresh token the account still holds, and one lost answer when the vendor may have renewed all the
// same. status is that of a whole answer, else 0.
func (o *stackOps) noteFailedRenewal(accountID, basis string, rejected, lost bool, status int, answer []byte) {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	account := o.heldLocked(accountID)
	if account == nil {
		return
	}
	o.noteRenewalLocked(accountID, now, func(f *renewalFacts) {
		if rejected && currentRefresh(account) == basis {
			f.refused(vendorErrorOf(answer))
		}
		if lost {
			f.lostAnswers++
		}
		switch {
		case rejected:
			f.ended(callRefused, status, now)
		case lost:
			f.ended(callUnanswered, status, now)
		default:
			f.ended(callFailed, status, now)
		}
	})
}

// noteGoodRenewal keeps that the vendor answered a renewal with a token.
func (o *stackOps) noteGoodRenewal(accountID string, status int) {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.heldLocked(accountID) != nil {
		o.noteRenewalLocked(accountID, now, func(f *renewalFacts) { f.ended(callOK, status, now) })
	}
}

// noteConfirmTest keeps how a confirm test ended; answer nil: it did not run.
func (o *stackOps) noteConfirmTest(accountID string, answer *accountTestAnswer) {
	now := o.now()
	test := vendorCall{result: callNotRun, hourMS: floorHour(now)}
	if answer != nil {
		test.result = callFailed
		if answer.Status != nil {
			test.status = *answer.Status
		}
		switch {
		case answer.Outcome == "ok":
			test.result = callOK
		case test.status == http.StatusUnauthorized:
			test.result = callRefused
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.accounts[accountID] != nil {
		o.noteRenewalLocked(accountID, now, func(f *renewalFacts) { f.confirmTest = test })
	}
}

// renewalRecord holds an account's facts, and what is told of them. The container chooses what it sends to the vendor's
// token endpoint and how often, and the relay's operator reads this record: a change that showed at once would let the
// one write to the other. So a change shows when its hour is over, all of an hour's together, one state an account and
// hour (docs/relay-changes-v2.md V8).
type renewalRecord struct {
	facts renewalFacts
	// closed is the facts as they were when the hour of the last change began.
	closed renewalFacts
	hourMS int64
}

// told is what may be told at now.
func (r renewalRecord) told(now time.Time) renewalFacts {
	if floorHour(now) > r.hourMS {
		return r.facts
	}
	return r.closed
}

func (o *stackOps) noteRenewalLocked(accountID string, now time.Time, change func(*renewalFacts)) {
	record := o.renewals[accountID]
	if hour := floorHour(now); hour > record.hourMS {
		record.closed, record.hourMS = record.facts, hour
	}
	change(&record.facts)
	o.keepRenewalLocked(accountID, record)
}

// newCredentialLocked drops the vendor's words with the credential they were said of, at once: a push is the relay's doing, not
// the container's.
func (o *stackOps) newCredentialLocked(accountID string) {
	record := o.renewals[accountID]
	record.facts.vendorError, record.closed.vendorError = "", ""
	record.facts.authRefusal, record.closed.authRefusal = "", ""
	o.keepRenewalLocked(accountID, record)
}

func (o *stackOps) keepRenewalLocked(accountID string, record renewalRecord) {
	if record.facts == (renewalFacts{}) && record.closed == (renewalFacts{}) {
		delete(o.renewals, accountID)
		return
	}
	if o.renewals == nil {
		o.renewals = map[string]renewalRecord{}
	}
	o.renewals[accountID] = record
}

// sameCredential is whether a pushed account carries on with the tokens egress held.
func sameCredential(held, pushed *opsAccount) bool {
	return held.vendor == pushed.vendor && held.credentialType == pushed.credentialType &&
		held.fields["access_token"] == pushed.fields["access_token"] && held.fields["refresh_token"] == pushed.fields["refresh_token"]
}
