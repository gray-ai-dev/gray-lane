package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// A relay's sign-in inside the VM (docs/design/relay-in-cvm-login.md). A `password` account (ChatGPT or Claude) reaches
// egress in the own-call push (stack_ops.go) with its sealed e-mail, password and optional TOTP secret. The relay's own
// software signs it in, by its own logic, through the sign-in proxy (signin_proxy.go): each request inside a CONNECT
// tunnel to a vendor's sign-in host is one sign-in call (loginCall).
//
// How it signs in is the relay's: egress keeps only the customer's line. A call that names a customer request
// (X-Gray-Request) is refused, so no sign-in call is bound to one or writes into its feed; the call goes only to the
// exact calls of the vendor's row (vendor-sign-in-v2.json, signin_rows.go), and for a password account also to its
// sign-in steps' hosts and paths, where a path that would send text the call chose to an address it names, or store it
// in the account where it can be read outside the VM (sign-up, password reset, a change of e-mail or profile, an
// invite, MFA enrolment), is refused; through the account's own proxy, never following a redirect. No call names an
// address but the account's sealed one (loginAddressCode). The rest are bounds on egress's own resources
// (loginInFlightMax, loginBodyMax, loginTokenAnswerMax).
//
// The secrets: the container may hold them (the account-state view serves them) or write {{gray.username}},
// {{gray.password}} and {{gray.totp}} where its logic puts them, which egress fills in on the way out (the TOTP code
// computed at that moment). Cookies, redirects and answers pass through as the vendor sent them. On the vendor's token
// endpoint egress also reads the answer: a token in it becomes the account's own-call token, which the lane serves through
// /credentials and egress refreshes. No line egress logs carries a value from a sign-in call.

const (
	// The bounds on egress's own resources, wide of any sign-in. One call holds at most its body twice (as read and
	// as filled: the filled query and body together are at most loginBodyMax, loginFill.left) and, on the token
	// endpoint, the answer: 16 calls at once hold at most about 48 MiB beside the relay calls' own budget
	// (-stack-max-bytes). A sign-in step's body is a few KiB and a token answer a few KiB, so the caps are over a
	// hundred times what one needs; one account signs in one call at a time, so 16 calls at once is 16 accounts
	// signing in together, and a 17th waits for one of them (503 login_busy, retry).
	loginInFlightMax    = 16
	loginBodyMax        = 1 << 20
	loginTokenAnswerMax = 1 << 20
	loginCallCap        = 60 * time.Second
	// loginTokenLead: a token that ends within this is no longer good: the account's state says it needs a sign-in.
	loginTokenLead = 5 * time.Minute
	// defaultLoginPersistWait (-login-persist-wait): how long a token answer waits for the lane to write its family to
	// the vault. The lane reads egress's tokens every LANE_STACK_POLL_MS (5 s, workers/gateway/src/lane/entry.ts
	// `pollMs`) and writes one vault version (fsynced) per round: 10 s is two rounds, inside the 20 s a reference relay
	// program waits for a token answer (new-api service/codex_oauth.go defaultHTTPTimeout).
	defaultLoginPersistWait = 10 * time.Second

	// The sealed values' bounds (the lane's checks are the same: @gray/relay-connector credential.ts).
	loginUsernameMax = 254
	loginPasswordMax = 1024
	loginSecretMin   = 10
	loginSecretMax   = 64

	placeholderMark     = "{{gray."
	placeholderUsername = "{{gray.username}}"
	placeholderPassword = "{{gray.password}}"
	placeholderTOTP     = "{{gray.totp}}"

	// Closed location kinds for the whole-value login placeholder rule and its observe/enforce logs.
	placeholderLocJSONKey         = "json_key"
	placeholderLocJSONValueAffix  = "json_value_affix"
	placeholderLocFormKey         = "form_key"
	placeholderLocFormValueAffix  = "form_value_affix"
	placeholderLocQueryKey        = "query_key"
	placeholderLocQueryValueAffix = "query_value_affix"
	placeholderLocURLHost         = "url_host"
	placeholderLocURLPath         = "url_path"

	// loginPlaceholderObservedEvent is the structured log event emitted whenever a non-whole-value login
	// placeholder is seen (in Step 1 observe mode and Step 2 enforce mode). It carries only closed strings,
	// the vendor ID, the opaque account ID, and the counter value; never secrets, expanded text, or request bytes.
	loginPlaceholderObservedEvent = "login_placeholder_not_whole_value_observed"
	// loginPlaceholderCounterCap bounds the per-(vendor, account_id, location, placeholder) counter map in memory.
	loginPlaceholderCounterCap = 16384
)

// loginHostRule is one host of a password account's sign-in steps: the paths it opens (nil: every path but the refused
// ones).
type loginHostRule struct {
	prefixes []string
}

// loginTokenEndpoints are where each vendor's sign-in ends (an answer there with a token makes it the account's), read
// from the vendor sign-in rows (vendor-sign-in-v2.json, signin_rows.go), reviewed as data. Beside its exact calls, a
// row holds the hosts a password account's own sign-in steps reach (password_steps), as version 1 had them:
//
//   - chatgpt_codex: auth.openai.com, the issuer of the Codex CLI's sign-in and token exchange (openai/codex
//     codex-rs/login/src/server.rs DEFAULT_ISSUER; relay-kit login/codex-oauth.ts). It serves sign-in only, so every
//     path is open to a password step but the refused ones.
//   - anthropic: the hosts Claude Code 2.1.319 names in its OAuth configuration (read from the published client,
//     2026-11-09): claude.com/cai/oauth/authorize (a Claude subscription's authorize), platform.claude.com/oauth/authorize
//     (a Console account's), platform.claude.com/oauth/code/callback, and the origin https://claude.ai. claude.ai and
//     platform.claude.com also serve stored content (conversations, projects, files, the Console), so only their
//     sign-in paths are open to a password step: the OAuth paths the client names, and on claude.ai the sign-in pages
//     by their names (`/login`, `/api/auth/`), which the client does not list.
var loginTokenEndpoints = loginTables(signInRows)

// loginTokenRule is a vendor's token endpoints, where its sign-in ends (an answer there with a token makes it the
// account's), and what a token answer must carry beyond RFC 6749's fields.
type loginTokenRule struct {
	endpoints []loginTokenEndpoint
	// accountIDClaim: the access token must carry the ChatGPT account id claim, which serving names (stack_relay.go
	// codexClaimAccountID); an answer without it is unreadable.
	accountIDClaim bool
}

type loginTokenEndpoint struct{ host, path string }

// loginGrantTypes are the grant types a token-endpoint call may name: the ones CLIProxyAPI, sub2api and new-api send to
// these endpoints (read 2026-11-11). Any other (the Codex CLI's token exchange for an API key, whose answer is not a
// token family) is refused before the vendor, so its answer is never installed as one.
var loginGrantTypes = map[string]bool{"authorization_code": true, "refresh_token": true}

// tokenEndpoint is whether a call is to one of the vendor's token endpoints, in any spelling the server may read as it
// (case, repeated or trailing slashes, dot segments).
func (rule loginTokenRule) tokenEndpoint(method, host, decodedPath string) bool {
	if method != http.MethodPost {
		return false
	}
	clean := path.Clean(strings.ToLower(decodedPath))
	for _, endpoint := range rule.endpoints {
		if host == endpoint.host && clean == endpoint.path {
			return true
		}
	}
	return false
}

func (rule loginTokenRule) hasHost(host string) bool {
	for _, endpoint := range rule.endpoints {
		if host == endpoint.host {
			return true
		}
	}
	return false
}

func anyVendorTokenPath(decodedPath string) bool {
	clean := path.Clean(strings.ToLower(decodedPath))
	for _, rule := range loginTokenEndpoints {
		for _, endpoint := range rule.endpoints {
			if clean == endpoint.path {
				return true
			}
		}
	}
	return false
}

func isDeviceFlowPath(vendor, decodedPath string) bool {
	device := signInRows[vendor].DeviceCode
	if device == nil {
		return false
	}
	clean := path.Clean(strings.ToLower(decodedPath))
	return clean == device.Path || (device.TokenPath != "" && clean == device.TokenPath)
}

// isTokenAttempt reports whether a sign-in proxy request is attempting a token exchange or refresh (including
// misspelled paths, wrong methods on a token endpoint, wrong hosts with a known token path, or non-device POSTs
// on a non-password subscription account's sign-in proxy). Password accounts' non-token sign-in steps and
// device-code flow endpoints return false so they do not count as token-exchange failures.
func isTokenAttempt(vendor string, password bool, method, host, rawPath string) bool {
	rule := loginTokenEndpoints[vendor]
	decodedPath, err := url.PathUnescape(rawPath)
	if err == nil {
		if rule.tokenEndpoint(method, host, decodedPath) {
			return true
		}
		if method != http.MethodPost && rule.tokenEndpoint(http.MethodPost, host, decodedPath) {
			return true
		}
		if method == http.MethodPost && anyVendorTokenPath(decodedPath) {
			return true
		}
		if !password && method == http.MethodPost && !isDeviceFlowPath(vendor, decodedPath) {
			return true
		}
		return false
	}
	return !password && method == http.MethodPost
}

// The sign-in channel's refusals: closed codes, never a value from the call.
const (
	errLoginAccountUnknown     = "login_account_unknown"
	errLoginRequestBound       = "login_request_bound"
	errLoginHostRefused        = "login_host_refused"
	errLoginMethodRefused      = "login_method_refused"
	errLoginPathRefused        = "login_path_refused"
	errLoginHeaderRefused      = "login_header_refused"
	errLoginBodyRefused        = "login_body_refused"
	errLoginBodyTooLarge       = "login_body_too_large"
	errLoginPlaceholderRefused = "login_placeholder_refused"
	errLoginBusy               = "login_busy"
	// errLoginRateLimited: the account made -login-calls-per-minute sign-in calls this minute; 429 with Retry-After,
	// never a vendor's word.
	errLoginRateLimited = "login_rate_limited"
	// errLoginHeld (P7): this VM is not its relay's serving instance during a rollout, or has not yet read the vault's
	// newest version (the lane's hold); the serving one signs in.
	errLoginHeld = "login_held"
	// errLoginRefreshStale: a token-endpoint call presents a refresh token that is not the account's current one (the
	// vault's, or the pending family's): another call rotated it, and using it again could revoke the account's family.
	errLoginRefreshStale = "login_refresh_stale"
	// errLoginPersistPending: a refresh arrived while a previous token family already awaits persist-first
	// acknowledgement, or the vendor answered a token that the lane has not written to the vault within
	// loginPersistWait; the family stays pending and is persisted on a later poll. The answer is withheld.
	errLoginPersistPending = "login_persist_pending"
	// errLoginGrantRefused: a token-endpoint call names no grant type, one outside loginGrantTypes, or both
	// authorization_code and refresh_token in the same request.
	errLoginGrantRefused = "login_grant_refused"
	// errLoginAnswerUnreadable: the vendor answered 2xx but egress cannot read a token family from the answer (RFC 6749's
	// fields, and the vendor's required claim); the answer, which may hold a token, is not handed out.
	errLoginAnswerUnreadable = "login_answer_unreadable"
)

// The closed outcome codes of a token exchange, as the container's view and Gray's report carry them
// (@gray/lane-wire STACK_LOGIN_CODES). Includes vendor/network faults, pre-vendor egress refusals on the token
// endpoint, and persist timeouts so opsLoginHealth never hides failed refreshes behind failures: 0.
const (
	loginCodeVendorRejected = "vendor_rejected"
	loginCodeInvalidAnswer  = "invalid_answer"
	loginCodeProxyFailed    = "proxy_failed"
	loginCodeConnectFailed  = "connect_failed"
	loginCodeTimeout        = "timeout"
	loginCodeEgressError    = "egress_error"
)

var stackLoginCodes = []string{
	loginCodeVendorRejected, loginCodeInvalidAnswer, loginCodeProxyFailed, loginCodeConnectFailed, loginCodeTimeout, loginCodeEgressError,
	errStackHelloRefused, errLoginHeld, errLoginRateLimited, errLoginHostRefused, errLoginPathRefused, errLoginHeaderRefused,
	errLoginBusy, errLoginBodyRefused, errLoginGrantRefused, errLoginRefreshStale, errLoginNoSession, errLoginPersistPending,
}

// loginRefusalOutcome maps an egress refusal code to its closed STACK_LOGIN_CODES value; false when the code is not
// attributable to a held account (e.g. login_account_unknown).
func loginRefusalOutcome(code string) (string, bool) {
	switch code {
	case errStackHelloRefused,
		errLoginHeld,
		errLoginRateLimited,
		errLoginHostRefused,
		errLoginPathRefused,
		errLoginHeaderRefused,
		errLoginBusy,
		errLoginBodyRefused,
		errLoginGrantRefused,
		errLoginRefreshStale,
		errLoginNoSession,
		errLoginPersistPending:
		return code, true
	case errLoginBodyTooLarge, errLoginPlaceholderRefused, errLoginPlaceholderNotWholeValue:
		return errLoginBodyRefused, true
	case errLoginRequestBound:
		return errLoginHeaderRefused, true
	case errLoginMethodRefused:
		return errLoginPathRefused, true
	case errEgressLimit, errLoginProxyReady, errInternal:
		return loginCodeEgressError, true
	}
	return "", false
}

// The states of a password account's sign-in: egress holds a good token, or it does not.
const (
	loginStateSignedIn = "signed_in"
	loginStateNeeded   = "needed"
)

func loginRefusalStatus(code string) (int, bool) {
	switch code {
	case errLoginAccountUnknown:
		return http.StatusNotFound, true
	case errLoginRequestBound:
		return http.StatusForbidden, true
	case errLoginHostRefused, errLoginMethodRefused, errLoginPathRefused:
		return http.StatusBadRequest, true
	case errLoginHeaderRefused, errLoginBodyRefused, errLoginPlaceholderRefused, errLoginPlaceholderNotWholeValue, errLoginGrantRefused:
		return http.StatusUnprocessableEntity, true
	case errLoginBodyTooLarge:
		return http.StatusRequestEntityTooLarge, true
	case errLoginRefreshStale:
		return http.StatusConflict, true
	case errLoginAnswerUnreadable:
		return http.StatusBadGateway, true
	case errLoginBusy, errLoginHeld, errLoginPersistPending:
		return http.StatusServiceUnavailable, true
	case errLoginRateLimited:
		return http.StatusTooManyRequests, true
	}
	return 0, false
}

// opsLogin is a password account's sealed sign-in and how its token exchanges went.
type opsLogin struct {
	username string
	password string
	totp     []byte // the decoded TOTP secret; nil when none is sealed
	// totpText is the sealed secret as pushed (base32), for the container's view.
	totpText string

	failures int
	last     *loginOutcome
	lastOK   time.Time
	// pushedPacing is the pacing a push carried (stack_persist.go), taken in `put` only when egress held none.
	pushedPacing *loginPacing
}

type loginOutcome struct {
	outcome string
	code    string
	at      time.Time
}

type wireOpsLogin struct {
	Username   *string `json:"username"`
	Password   *string `json:"password"`
	TOTPSecret *string `json:"totp_secret"`
	// Pacing (P2e-2, stack_persist.go): the sign-in's failures and times as the VM's vault kept them, which egress takes
	// only when it holds none of its own for the account (after a restart).
	Pacing *wireLoginPacing `json:"pacing"`
}

// parseLogin checks the push's login member: the sealed e-mail (printable ASCII, one `@`), the password (UTF-8 without
// control characters) and the TOTP secret (RFC 4648 base32, upper case, no padding, 10 to 64 bytes).
func parseLogin(w *wireOpsLogin) (*opsLogin, bool) {
	if w == nil || w.Username == nil || w.Password == nil {
		return nil, false
	}
	username, password := *w.Username, *w.Password
	if len(username) < 3 || len(username) > loginUsernameMax || strings.Count(username, "@") != 1 || strings.HasPrefix(username, "@") ||
		strings.HasSuffix(username, "@") {
		return nil, false
	}
	for i := 0; i < len(username); i++ {
		if username[i] <= 0x20 || username[i] > 0x7e {
			return nil, false
		}
	}
	if password == "" || len(password) > loginPasswordMax || !utf8.ValidString(password) {
		return nil, false
	}
	for _, r := range password {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return nil, false
		}
	}
	login := &opsLogin{username: username, password: password}
	if w.TOTPSecret != nil {
		secret, ok := decodeTOTPSecret(*w.TOTPSecret)
		if !ok {
			return nil, false
		}
		login.totp, login.totpText = secret, *w.TOTPSecret
	}
	if w.Pacing != nil {
		pacing, ok := parseLoginPacing(w.Pacing)
		if !ok {
			return nil, false
		}
		login.pushedPacing = pacing
	}
	return login, true
}

func decodeTOTPSecret(text string) ([]byte, bool) {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return nil, false
		}
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(secret) < loginSecretMin || len(secret) > loginSecretMax {
		return nil, false
	}
	return secret, true
}

// totpCode is RFC 6238's TOTP: HMAC-SHA-1 over the 30-second steps since the Unix epoch, truncated as RFC 4226 §5.3
// does, `digits` long (6 in use; RFC 6238 appendix B's vectors are 8).
func totpCode(secret []byte, at time.Time, digits int) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod)
}

// sameIdentity is a push of the same sign-in identity: how it went, and the token it ended with, carry over.
func (l *opsLogin) sameIdentity(other *opsLogin) bool {
	return l != nil && other != nil && l.username == other.username
}

func (l *opsLogin) carry(held *opsLogin) {
	l.failures, l.last, l.lastOK = held.failures, held.last, held.lastOK
}

// loginNeeded: egress holds no access token for the account, the one it holds ends within loginTokenLead, or the
// vendor refused its refresh token (recordLogin). Only the views read it: a sign-in may run at any time.
func (o *stackOps) loginNeeded(account *opsAccount, now time.Time) bool {
	if account.rejected {
		return true
	}
	// Persist first: a sign-in's family the lane has not written yet is a good token (no new sign-in for it); its
	// expiry decides, as an installed one's would.
	if p := account.pending; p != nil && p.access != "" {
		return p.expiresAt != 0 && !now.Before(time.Unix(p.expiresAt, 0).Add(-loginTokenLead))
	}
	if account.fields["access_token"] == "" {
		return true
	}
	if account.expiresAt != 0 && !now.Before(time.Unix(account.expiresAt, 0).Add(-loginTokenLead)) {
		return true
	}
	return false
}

func (o *stackOps) loginState(account *opsAccount, now time.Time) string {
	if o.loginNeeded(account, now) {
		return loginStateNeeded
	}
	return loginStateSignedIn
}

// ------------------------------------------------------------------------------------------- the container's route

func writeLoginRefusal(w http.ResponseWriter, code, header string) {
	status, ok := loginRefusalStatus(code)
	if !ok {
		writeRefusal(w, code)
		return
	}
	body := errorBody{Error: code, Header: header}
	if code == errLoginPlaceholderNotWholeValue {
		body.Detail = loginPlaceholderNotWholeValueDetail
	}
	writeError(w, status, body)
}

// loginDeniedWords are words of a sign-in path that would send text the call chose to an address it names, or store it
// in the account where it is read outside the VM: sign-up and its "about you" step (a new address gets mail, a name is
// stored), password reset and recovery (mail to the address named), a change or update of the e-mail, the profile or
// the settings, an invite (mail to any address), MFA enrolment (a code to a phone number named). A path any of whose
// words (split at every character but a letter or a digit) is one of them is refused; so is a segment that reads as one
// of the joined words with its separators removed ("sign-up", "about_you").
var loginDeniedWords = map[string]bool{
	"create": true, "register": true, "registration": true, "signup": true, "reset": true, "forgot": true, "recover": true,
	"recovery": true, "change": true, "update": true, "edit": true, "invite": true, "invites": true, "invitation": true,
	"profile": true, "settings": true, "preferences": true, "birthday": true, "birthdate": true, "enroll": true, "enrol": true,
	"enrollment": true,
}

var loginDeniedJoined = []string{"signup", "aboutyou", "createaccount"}

// loginPathAllowed reads the decoded path of a password account's sign-in step against the host's rule: its prefixes,
// no refused word, no `%` left after one decoding (a second decoding by the server could spell a refused word), and no
// `@` (no address, loginAddressCode).
func loginPathAllowed(rule loginHostRule, decoded string) bool {
	if strings.ContainsAny(decoded, "%@") || strings.Contains(decoded, placeholderMark) {
		return false
	}
	if rule.prefixes != nil {
		clean := path.Clean(decoded)
		open := false
		for _, prefix := range rule.prefixes {
			if strings.HasSuffix(prefix, "/") {
				open = open || strings.HasPrefix(clean+"/", prefix)
			} else {
				open = open || clean == prefix || strings.HasPrefix(clean, prefix+"/")
			}
		}
		if !open {
			return false
		}
	}
	for _, segment := range strings.Split(strings.ToLower(decoded), "/") {
		joined := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return -1
		}, segment)
		for _, word := range loginDeniedJoined {
			if joined == word {
				return false
			}
		}
		for _, word := range strings.FieldsFunc(segment, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
			if loginDeniedWords[word] {
				return false
			}
		}
	}
	return true
}

// loginAddressCode is the address rule (the review of 2026-11-13): a sign-in call names no address but the account's
// sealed e-mail. A vendor step that takes an e-mail (a sign-in's first step, "send me a code") mails the address it is
// given; an address the container chose could carry data out of the VM in its local part or its domain (the vendor's
// mail and DNS lookups), so the container may name only the one sealed with the account, by `{{gray.username}}` or by
// its value. A text is taken to name an address when it holds an `@`, or `%40` (an `@` a second decoding makes). The
// texts are every query name and value and, in a JSON body, every string and member name, in a form body every name
// and value, each as decoded; a body of another type is refused anyway (loginCall). A text that is exactly the sealed
// e-mail, or the sealed password (which may hold an `@`), passes: the relay sealed both before any customer request,
// so neither can carry one. An account without a sealed sign-in names no address at all. The code is
// login_path_refused for the query and login_body_refused for the body.
func loginAddressCode(query, media string, body []byte, login opsLogin) string {
	names := func(text string) bool {
		if !strings.Contains(text, "@") && !strings.Contains(strings.ToLower(text), "%40") {
			return false
		}
		return login.username == "" || (text != login.username && text != login.password)
	}
	if formNamesAddress(query, names) {
		return errLoginPathRefused
	}
	if len(body) == 0 {
		return ""
	}
	switch media {
	case "application/json":
		dec := jsontext.NewDecoder(bytes.NewReader(body))
		for {
			tok, err := dec.ReadToken()
			if errors.Is(err, io.EOF) {
				return ""
			}
			if err != nil {
				return errLoginBodyRefused
			}
			if tok.Kind() == '"' && names(tok.String()) {
				return errLoginBodyRefused
			}
		}
	case "application/x-www-form-urlencoded":
		if formNamesAddress(string(body), names) {
			return errLoginBodyRefused
		}
	}
	return ""
}

// formNamesAddress is whether a form text (a query or a form body) has a pair that names an address, or one that does
// not decode (egress could not tell).
func formNamesAddress(raw string, names func(string) bool) bool {
	if raw == "" {
		return false
	}
	for part := range strings.SplitSeq(raw, "&") {
		rawKey, rawValue, _ := strings.Cut(part, "=")
		key, errKey := url.QueryUnescape(rawKey)
		value, errValue := url.QueryUnescape(rawValue)
		if errKey != nil || errValue != nil || names(key) || names(value) {
			return true
		}
	}
	return false
}

type placeholderObserveKey struct {
	vendor      string
	accountID   string
	location    string
	placeholder string
}

type placeholderVendorLocKey struct {
	vendor   string
	location string
}

// loginPlaceholderObserver tracks non-whole-value placeholder observations per vendor, account, location,
// and closed placeholder name for the Step 1 observe-first rollout.
type loginPlaceholderObserver struct {
	mu        sync.Mutex
	counts    map[placeholderObserveKey]uint64
	vendorLoc map[placeholderVendorLocKey]uint64
	all       uint64
}

func (p *loginPlaceholderObserver) record(vendor, accountID, location, placeholder string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts == nil {
		p.counts = map[placeholderObserveKey]uint64{}
	}
	if p.vendorLoc == nil {
		p.vendorLoc = map[placeholderVendorLocKey]uint64{}
	}
	p.all++
	vlKey := placeholderVendorLocKey{vendor: vendor, location: location}
	p.vendorLoc[vlKey]++
	key := placeholderObserveKey{vendor: vendor, accountID: accountID, location: location, placeholder: placeholder}
	if _, ok := p.counts[key]; ok || len(p.counts) < loginPlaceholderCounterCap {
		p.counts[key]++
		return p.counts[key]
	}
	return p.vendorLoc[vlKey]
}

func (p *loginPlaceholderObserver) count(vendor, location string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.vendorLoc[placeholderVendorLocKey{vendor: vendor, location: location}]
}

func (p *loginPlaceholderObserver) countFor(vendor, accountID, location, placeholder string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.counts[placeholderObserveKey{vendor: vendor, accountID: accountID, location: location, placeholder: placeholder}]
}

func (p *loginPlaceholderObserver) total() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.all
}

type loginPlaceholderObservedLog struct {
	Level       string `json:"level"`
	Event       string `json:"event"`
	Mode        string `json:"mode"`
	Vendor      string `json:"vendor"`
	AccountID   string `json:"account_id"`
	Location    string `json:"location"`
	Placeholder string `json:"placeholder"`
	Count       uint64 `json:"count"`
}

func (o *stackOps) recordNonWholeValuePlaceholder(vendor, accountID, location, placeholder string) {
	if o == nil {
		return
	}
	count := o.placeholderObserver.record(vendor, accountID, location, placeholder)
	if o.srv == nil || o.srv.logger == nil {
		return
	}
	// Step 1 observe hits emit level="alert" because prefix/suffix concatenation without "@" still expands
	// and reaches the vendor's login host until Step 2 enforce mode is enabled (ceiling 2026-12-18).
	level := "alert"
	mode := "observe"
	if o.enforceWholeValuePlaceholders {
		level = "warn"
		mode = "enforce"
	}
	payload, err := json.Marshal(loginPlaceholderObservedLog{
		Level:       level,
		Event:       loginPlaceholderObservedEvent,
		Mode:        mode,
		Vendor:      vendor,
		AccountID:   accountID,
		Location:    location,
		Placeholder: placeholder,
		Count:       count,
	})
	if err != nil {
		return
	}
	o.srv.logger.Print(string(payload))
}

func (o *stackOps) accountVendor(accountID string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.leaseEnded(o.now()) {
		o.dropForLeaseLocked()
		return ""
	}
	if account := o.accounts[accountID]; account != nil {
		return account.vendor
	}
	return ""
}

// isWholePlaceholder reports whether s is exactly one supported login placeholder with no surrounding text.
func isWholePlaceholder(s string) bool {
	return s == placeholderUsername || s == placeholderPassword || s == placeholderTOTP
}

// observedKnownPlaceholderName returns the first supported placeholder appearing in s, or "" if none does.
func observedKnownPlaceholderName(s string) string {
	for rest := s; ; {
		i := strings.Index(rest, placeholderMark)
		if i < 0 {
			return ""
		}
		rest = rest[i:]
		switch {
		case strings.HasPrefix(rest, placeholderUsername):
			return placeholderUsername
		case strings.HasPrefix(rest, placeholderPassword):
			return placeholderPassword
		case strings.HasPrefix(rest, placeholderTOTP):
			return placeholderTOTP
		}
		rest = rest[len(placeholderMark):]
	}
}

// observedPlaceholderName maps any string holding placeholderMark to a closed placeholder name
// (one of the supported placeholders, or "unknown"), so no request-controlled bytes reach logs or counters.
func observedPlaceholderName(s string) string {
	if !strings.Contains(s, placeholderMark) {
		return ""
	}
	if name := observedKnownPlaceholderName(s); name != "" {
		return name
	}
	return "unknown"
}

func placeholderInHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if name := observedPlaceholderName(host); name != "" {
		return name
	}
	if strings.Contains(host, "%") {
		if unescaped, err := url.PathUnescape(host); err == nil {
			return observedPlaceholderName(unescaped)
		}
	}
	return ""
}

func placeholderInPath(rawPath, decodedPath string, decodedOK bool) string {
	if name := observedPlaceholderName(rawPath); name != "" {
		return name
	}
	if decodedOK {
		return observedPlaceholderName(decodedPath)
	}
	return ""
}

// loginFill is what the placeholders of one call become; the TOTP code is computed once per call, at its start.
type loginFill struct {
	username, password string
	totp               []byte
	at                 time.Time
	code               string
	// left is what the texts egress fills for the call (its query, then its body) may still take, together at most
	// loginBodyMax. Each fill stops, login_body_too_large, as soon as its text would pass it, while the text is
	// expanded and while it is encoded: a body that repeats a placeholder never makes egress build more than that.
	left int
	// hold, when non-nil, charges the filled output buffer against the server's global bodyBudget.
	hold *bodyHold
	// enforceWholeValue switches Step 2 enforcement on: any placeholder in a key or concatenated with a prefix/suffix
	// is refused with errLoginPlaceholderNotWholeValue. When false (Step 1 observe mode), keys stay refused with
	// errLoginPlaceholderRefused and value affixes are observed before expanding.
	enforceWholeValue bool
	// onNonWholeValue, when non-nil, records each non-whole-value placeholder placement (location, closed placeholder name).
	onNonWholeValue func(location, placeholder string)
}

func (f *loginFill) observeNonWholeValue(location, placeholder string) {
	if f.onNonWholeValue != nil {
		f.onNonWholeValue(location, placeholder)
	}
}

// text fills s's placeholders; the result is at most limit bytes, or the code is login_body_too_large.
func (f *loginFill) text(s string, limit int) (string, string) {
	if !strings.Contains(s, placeholderMark) {
		return s, ""
	}
	var b strings.Builder
	write := func(piece string) bool {
		if b.Len()+len(piece) > limit {
			return false
		}
		b.WriteString(piece)
		return true
	}
	for {
		i := strings.Index(s, placeholderMark)
		if i < 0 {
			if !write(s) {
				return "", errLoginBodyTooLarge
			}
			return b.String(), ""
		}
		if !write(s[:i]) {
			return "", errLoginBodyTooLarge
		}
		s = s[i:]
		var value string
		switch {
		case f.username == "" && f.password == "":
			// No sealed sign-in (a proxied call of an account without one): nothing to fill.
			return "", errLoginPlaceholderRefused
		case strings.HasPrefix(s, placeholderUsername):
			value, s = f.username, s[len(placeholderUsername):]
		case strings.HasPrefix(s, placeholderPassword):
			value, s = f.password, s[len(placeholderPassword):]
		case strings.HasPrefix(s, placeholderTOTP) && f.totp != nil:
			if f.code == "" {
				f.code = totpCode(f.totp, f.at, 6)
			}
			value, s = f.code, s[len(placeholderTOTP):]
		default:
			return "", errLoginPlaceholderRefused
		}
		if !write(value) {
			return "", errLoginBodyTooLarge
		}
	}
}

// jsonHasPlaceholder reports whether a strict JSON body holds the placeholder mark in a string, as decoded: a JSON
// encoder may spell any of its characters as an escape.
func jsonHasPlaceholder(body []byte) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return false
		}
		if tok.Kind() == '"' && strings.Contains(tok.String(), placeholderMark) {
			return true
		}
	}
}

// fillJSON fills a JSON body's placeholders. A body that is not strict JSON is refused: egress could not tell where a
// placeholder is. One without a placeholder passes as it came (changed false); one with any is re-written token by
// token, member order and number spellings as written, its string values' placeholders filled, and a placeholder in a
// member name refused. Under enforceWholeValue, a placeholder in a key or concatenated with any prefix/suffix is
// refused with errLoginPlaceholderNotWholeValue.
func fillJSON(body []byte, fill *loginFill) ([]byte, bool, string) {
	if checkStrictJSON(body) != nil {
		return nil, false, errLoginBodyRefused
	}
	if !jsonHasPlaceholder(body) {
		return body, false, ""
	}
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	out := &budgetedBuffer{limit: int64(fill.left), hold: fill.hold}
	enc := jsontext.NewEncoder(out, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, errLoginBodyRefused
		}
		if tok.Kind() != '"' {
			if enc.WriteToken(tok) != nil {
				if out.budgetExceeded {
					return nil, false, errEgressLimit
				}
				return nil, false, errLoginBodyRefused
			}
		} else {
			text := tok.String()
			kind, length := dec.StackIndex(dec.StackDepth())
			if kind == '{' && length%2 == 1 {
				if strings.Contains(text, placeholderMark) {
					fill.observeNonWholeValue(placeholderLocJSONKey, observedPlaceholderName(text))
					if fill.enforceWholeValue {
						return nil, false, errLoginPlaceholderNotWholeValue
					}
					return nil, false, errLoginPlaceholderRefused
				}
			} else if strings.Contains(text, placeholderMark) {
				if !isWholePlaceholder(text) {
					if name := observedKnownPlaceholderName(text); name != "" {
						fill.observeNonWholeValue(placeholderLocJSONValueAffix, name)
						if fill.enforceWholeValue {
							return nil, false, errLoginPlaceholderNotWholeValue
						}
					}
				}
				filled, code := fill.text(text, fill.left-int(enc.OutputOffset()))
				if code != "" {
					return nil, false, code
				}
				text = filled
			}
			if enc.WriteToken(jsontext.String(text)) != nil {
				if out.budgetExceeded {
					return nil, false, errEgressLimit
				}
				return nil, false, errLoginBodyRefused
			}
		}
		// The encoded text, escapes included, counts: the output never grows past the bound by more than one token.
		if int(enc.OutputOffset()) > fill.left {
			return nil, false, errLoginBodyTooLarge
		}
	}
	filled := bytes.TrimSuffix(out.buf, []byte("\n"))
	fill.left -= len(filled)
	return filled, true, ""
}

// fillForm fills an application/x-www-form-urlencoded text's placeholders (a body or a query), found in each pair as
// decoded: a form encoder percent-encodes the braces. A pair whose value holds none keeps its bytes, and a text with
// none comes back as it came (changed false). refused is the code for a text that does not decode: egress could not
// tell where a placeholder is.
func fillForm(raw string, fill *loginFill, refused string) (string, bool, string) {
	keyLoc, affixLoc := placeholderLocFormKey, placeholderLocFormValueAffix
	if refused == errLoginPathRefused {
		keyLoc, affixLoc = placeholderLocQueryKey, placeholderLocQueryValueAffix
	}
	return fillFormLocated(raw, fill, refused, keyLoc, affixLoc)
}

func fillFormLocated(raw string, fill *loginFill, refused, keyLoc, affixLoc string) (string, bool, string) {
	out := &budgetedBuffer{limit: int64(fill.left), hold: fill.hold}
	changed := false
	copied, start := 0, 0 // raw[:copied] is in out; the pair being read starts at start
	for part := range strings.SplitSeq(raw, "&") {
		pairStart := start
		start += len(part) + 1
		rawKey, rawValue, _ := strings.Cut(part, "=")
		key, errKey := url.QueryUnescape(rawKey)
		value, errValue := url.QueryUnescape(rawValue)
		if errKey != nil || errValue != nil {
			return "", false, refused
		}
		if strings.Contains(key, placeholderMark) {
			fill.observeNonWholeValue(keyLoc, observedPlaceholderName(key))
			if fill.enforceWholeValue {
				return "", false, errLoginPlaceholderNotWholeValue
			}
			return "", false, errLoginPlaceholderRefused
		}
		if !strings.Contains(value, placeholderMark) {
			continue
		}
		if !isWholePlaceholder(value) {
			if name := observedKnownPlaceholderName(value); name != "" {
				fill.observeNonWholeValue(affixLoc, name)
				if fill.enforceWholeValue {
					return "", false, errLoginPlaceholderNotWholeValue
				}
			}
		}
		// What the text is with this pair left out: out, the raw bytes before the pair, and those after it.
		rest := out.Len() + (pairStart - copied) + len(raw) - (pairStart + len(part))
		filled, code := fill.text(value, fill.left-rest)
		if code != "" {
			return "", false, code
		}
		escaped := url.QueryEscape(filled)
		if rest+len(rawKey)+1+len(escaped) > fill.left {
			return "", false, errLoginBodyTooLarge
		}
		if _, err := out.WriteString(raw[copied:pairStart]); err != nil {
			return "", false, errEgressLimit
		}
		if _, err := out.WriteString(rawKey); err != nil {
			return "", false, errEgressLimit
		}
		if err := out.WriteByte('='); err != nil {
			return "", false, errEgressLimit
		}
		if _, err := out.WriteString(escaped); err != nil {
			return "", false, errEgressLimit
		}
		copied, changed = pairStart+len(part), true
	}
	if !changed {
		return raw, false, ""
	}
	if _, err := out.WriteString(raw[copied:]); err != nil {
		return "", false, errEgressLimit
	}
	fill.left -= out.Len()
	return string(out.buf), true, ""
}

// loginGrayHeaders are egress's own (framing, hop-by-hop, the encoding it asks for): the container's value is left out.
var loginGrayHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true, "upgrade": true,
	"te": true, "trailer": true, "proxy-connection": true, "proxy-authorization": true, "accept-encoding": true,
}

// loginHeader is the call's header set as the vendor gets it: the container's, but egress's own and no `x-gray-*` (the
// proxy is the account's; a request id never leaves).
func loginHeader(in http.Header) (http.Header, string) {
	out := http.Header{}
	for name, values := range in {
		lower := strings.ToLower(name)
		switch {
		case strings.HasPrefix(lower, "x-gray-"):
			return nil, lower
		case loginGrayHeaders[lower]:
			continue
		}
		out[http.CanonicalHeaderKey(lower)] = append([]string(nil), values...)
	}
	out.Set("Accept-Encoding", "identity")
	return out, ""
}

// loginCall is one sign-in call: the account and its hosts, the fill, the call through the account's proxy, the answer.
func (o *stackOps) loginCall(rec *responseRecorder, r *http.Request, accountID, host, vendorPath string, entry *requestLog) {
	refuseRaw := func(code, header string) {
		entry.Error = code
		writeLoginRefusal(rec, code, header)
	}
	o.mu.Lock()
	// Past the KMS lease's end no sign-in call is made, and the set goes (stack_lease.go).
	if o.leaseEnded(o.now()) {
		o.dropForLeaseLocked()
	}
	account := o.accounts[accountID]
	var login opsLogin
	var vendor string
	var spec *egressSpec
	// A call through the sign-in proxy (signin_proxy.go) may be any subscription account's, a password account's
	// included.
	call := signInCallOf(r)
	if account != nil && (account.login != nil || (call != nil && subscriptionAccount(account))) {
		vendor, spec = account.vendor, account.spec
		if account.login != nil {
			login = *account.login
		}
		if call != nil {
			call.vendor = vendor
			call.password = account.login != nil
		}
	}
	held := o.hold
	o.mu.Unlock()
	if vendor == "" {
		refuseRaw(errLoginAccountUnknown, "")
		return
	}
	row, password := signInRows[vendor], login.username != ""
	tokenAttempt := isTokenAttempt(vendor, password, r.Method, host, vendorPath)
	refuse := func(code, header string) {
		if tokenAttempt {
			o.recordTokenFailure(accountID, code)
		}
		refuseRaw(code, header)
	}
	if held {
		refuse(errLoginHeld, "")
		return
	}
	if wait := o.loginRate.take(accountID, o.now()); wait > 0 {
		rec.Header().Set("Retry-After", strconv.Itoa(wait))
		refuse(errLoginRateLimited, "")
		return
	}
	// Every account: the row's exact calls. A password account (a sealed sign-in) also: its own sign-in steps.
	if name := placeholderInHost(host); name != "" {
		o.recordNonWholeValuePlaceholder(vendor, accountID, placeholderLocURLHost, name)
		if o.enforceWholeValuePlaceholders {
			if tokenAttempt {
				o.recordTokenFailure(accountID, errLoginHostRefused)
			}
			refuseRaw(errLoginPlaceholderNotWholeValue, "")
			return
		}
		refuse(errLoginHostRefused, "")
		return
	}
	if !row.tunnelHost(host, password) {
		refuse(errLoginHostRefused, "")
		return
	}
	decodedPath, err := url.PathUnescape(vendorPath)
	if name := placeholderInPath(vendorPath, decodedPath, err == nil); name != "" {
		o.recordNonWholeValuePlaceholder(vendor, accountID, placeholderLocURLPath, name)
		if o.enforceWholeValuePlaceholders {
			if tokenAttempt {
				o.recordTokenFailure(accountID, errLoginPathRefused)
			}
			refuseRaw(errLoginPlaceholderNotWholeValue, "")
			return
		}
		refuse(errLoginPathRefused, "")
		return
	}
	if err != nil || (!row.call(r.Method, host, vendorPath) && !(password && row.passwordStep(host, decodedPath))) {
		refuse(errLoginPathRefused, "")
		return
	}
	header, named := loginHeader(r.Header)
	if named != "" {
		refuse(errLoginHeaderRefused, named)
		return
	}
	tokenRule := loginTokenEndpoints[vendor]
	tokenCall := tokenRule.tokenEndpoint(r.Method, host, decodedPath)
	if tokenCall {
		// One token call per account at a time, egress's own refresh included (tokenCalls). A call waits for its account's
		// slot before it takes one of the sign-in calls' (loginSlots): one account's retries never hold the others' off.
		waitCtx, cancelWait := o.withLeaseContext(r.Context())
		release, taken := o.tokenCalls.take(waitCtx, accountID, o.persistWait)
		cancelWait()
		if !taken {
			if o.dropIfLeaseEnded() {
				refuse(errLoginAccountUnknown, "")
				return
			}
			refuse(errLoginBusy, "")
			return
		}
		defer release()
	}
	if !o.loginSlots.take() {
		refuse(errLoginBusy, "")
		return
	}
	defer o.loginSlots.give()

	var body []byte
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		read, readBytes, release, err := o.srv.readRequestBody(r, loginBodyMax)
		defer release()
		entry.RequestBytes = readBytes
		switch {
		case errors.Is(err, errBodyBudgetExceeded):
			refuse(errEgressLimit, "")
			return
		case errors.Is(err, errBodyTooLargeRequest):
			refuse(errLoginBodyTooLarge, "")
			return
		case err != nil:
			refuse(errLoginBodyRefused, "")
			return
		}
		body = read
	}
	// Re-check the KMS lease after waiting on slots and reading the request body, before filling secrets or dialing.
	if o.dropIfLeaseEnded() {
		refuse(errLoginAccountUnknown, "")
		return
	}
	media := ""
	if parsed, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil {
		media = strings.ToLower(parsed)
	}
	// The address rule, on the text the container wrote (a placeholder is not an address).
	if code := loginAddressCode(r.URL.RawQuery, media, body, login); code != "" {
		refuse(code, "")
		return
	}
	filledHold := &bodyHold{budget: &o.srv.bodyBudget}
	defer filledHold.free()
	fill := &loginFill{
		username:          login.username,
		password:          login.password,
		totp:              login.totp,
		at:                o.now(),
		left:              loginBodyMax,
		hold:              filledHold,
		enforceWholeValue: o.enforceWholeValuePlaceholders,
		onNonWholeValue: func(location, placeholder string) {
			o.recordNonWholeValuePlaceholder(vendor, accountID, location, placeholder)
		},
	}
	query, queryChanged, code := fillFormLocated(r.URL.RawQuery, fill, errLoginPathRefused, placeholderLocQueryKey, placeholderLocQueryValueAffix)
	bodyChanged := false
	if code == "" && len(body) > 0 {
		// A placeholder is found in the body as its type decodes it.
		switch media {
		case "application/json":
			body, bodyChanged, code = fillJSON(body, fill)
		case "application/x-www-form-urlencoded":
			if text, changed, formCode := fillFormLocated(string(body), fill, errLoginBodyRefused, placeholderLocFormKey, placeholderLocFormValueAffix); formCode != "" {
				code = formCode
			} else if changed {
				body, bodyChanged = []byte(text), true
			}
		default:
			// Egress fills a placeholder only where it can find one: in a JSON string or a form value. And it reads
			// a body for an address only as JSON or a form: a body of another type, which egress cannot read, could
			// name one, so it is refused.
			if bytes.Contains(body, []byte(placeholderMark)) {
				code = errLoginPlaceholderRefused
			} else {
				code = errLoginBodyRefused
			}
		}
	}
	// Re-check the address rule after template expansion so a concatenated placeholder (for example
	// "{{gray.username}}.evil.test" or "https://{{gray.username}}.evil.test") cannot bypass "@" checks when
	// expanded, even while Step 1 observe mode is active.
	if code == "" && (queryChanged || bodyChanged) {
		if addrCode := loginAddressCode(query, media, body, login); addrCode != "" {
			code = addrCode
		}
	}
	if code == "" {
		// The session rules and the boundary rewriting of a proxied call (signin_session.go).
		prev := body
		query, body, code = call.outbound(r.Method, host, decodedPath, r.Header.Get("Content-Type"), query, body)
		if code == "" && len(body) > 0 && (len(prev) == 0 || &body[0] != &prev[0]) {
			if !filledHold.grow(int64(cap(body))) {
				code = errEgressLimit
			}
		}
	}
	if code != "" {
		refuse(code, "")
		return
	}

	target := &url.URL{Scheme: "https", Host: host, Opaque: vendorPath, RawQuery: query}
	plan := requestPlan{route: route{name: routeSignInProxyCall, host: host}, target: target, spec: spec}
	// The call's vendor connection is its account's own, as a relay call's is (mirror_dial.go accountOf): two accounts
	// with one proxy, or with none, never share a connection to the vendor's sign-in host.
	vendorCtx := context.WithValue(r.Context(), mirrorAccountKey{}, accountID)
	if !tokenCall {
		// Every other call: the vendor's answer streams back as it came, cookies and redirects included.
		leaseCtx, cancelLease := o.withLeaseContext(vendorCtx)
		defer cancelLease()
		ctx, cancel := context.WithTimeout(leaseCtx, loginCallCap)
		defer cancel()
		entry.Error = o.srv.forward(ctx, o.srv.relayClient, rec, r.Method, plan, header, body, nil, call.observer(r.Method, host, decodedPath))
		if entry.Error == errResponseRead || entry.Error == errEgressLimit {
			panic(http.ErrAbortHandler)
		}
		return
	}
	// The token exchange, holding the account's slot: a grant type a token family comes from, and only the account's
	// current refresh token (a second use of a rotated one fails, and may revoke the family).
	grants, presented, code := readTokenCall(query, body)
	if code == "" && (len(grants) == 0 || !allGrantsKnown(grants) || (inList(grants, "refresh_token") && inList(grants, "authorization_code"))) {
		code = errLoginGrantRefused
	}
	isRefresh := inList(grants, "refresh_token")
	var basis string
	if code == "" {
		code, basis = o.tokenCallRefusal(accountID, presented, isRefresh)
	}
	if code != "" {
		refuse(code, "")
		return
	}
	// A caller that went away while it waited sends nothing; once sent, the call runs to its end whatever the caller
	// does (the vendor rotates the family when it answers, and the family must reach the vault), except when the KMS
	// lease itself ends.
	if r.Context().Err() != nil {
		entry.Error = errClientWrite
		return
	}
	// The answer is read whole (at most loginTokenAnswerMax), charged against the global body budget, a token in it
	// becomes the account's, and the answer passes back as it came, once the family is in the vault (persist first;
	// at once in phase 1).
	captureHold := &bodyHold{budget: &o.srv.bodyBudget}
	defer captureHold.free()
	capture := &captureWriter{header: http.Header{}, limit: loginTokenAnswerMax, hold: captureHold}
	leaseCtx, cancelLease := o.withLeaseContext(context.WithoutCancel(vendorCtx))
	defer cancelLease()
	ctx, cancel := context.WithTimeout(leaseCtx, loginCallCap)
	defer cancel()
	answered := &responseRecorder{ResponseWriter: capture}
	forwardCode := o.srv.forward(ctx, o.srv.relayClient, answered, r.Method, plan, header, body, nil, nil)
	outcome := ""
	var token *loginToken
	// rejected: the vendor refused a refresh token (a 4xx answer to a refresh_token grant, such as invalid_grant): the
	// account needs a sign-in now, not once its access token nears its end. Transient 408/429 and 5xx or a failed
	// connection are not refusals of the refresh token.
	rejected := false
	switch {
	case capture.budgetExceeded:
		outcome = loginCodeEgressError
	case forwardCode == "" && capture.status >= 200 && capture.status <= 299:
		token, outcome = readLoginToken(capture.body, tokenRule.accountIDClaim, o.now())
	case forwardCode == "":
		outcome = loginCodeVendorRejected
		rejected = capture.status >= 400 && capture.status <= 499 &&
			capture.status != http.StatusTooManyRequests && capture.status != http.StatusRequestTimeout &&
			inList(grants, "refresh_token")
	case ctx.Err() != nil:
		outcome = loginCodeTimeout
	case forwardCode == errClientWrite:
		outcome = loginCodeInvalidAnswer
	case forwardCode == errProxyFailed:
		outcome = loginCodeProxyFailed
	case forwardCode == errConnectFailed || forwardCode == errTLSFailed || forwardCode == errUpstreamFailed || forwardCode == errResponseRead:
		outcome = loginCodeConnectFailed
	default:
		outcome = loginCodeEgressError
	}
	if isRefresh {
		whole, status := forwardCode == "" && !capture.budgetExceeded, 0
		if whole {
			status = capture.status
		}
		if token == nil {
			o.noteFailedRenewal(accountID, basis, rejected, answered.sent && !(whole && notTaken(status)), status, capture.body)
		} else {
			o.noteGoodRenewal(accountID, status)
		}
	}
	seq := o.recordLogin(accountID, login.username, basis, token, outcome, rejected, isRefresh)
	if capture.budgetExceeded {
		call.exchanged(false, outcome)
		refuseRaw(errEgressLimit, "")
		return
	}
	if forwardCode == "" && capture.status >= 200 && capture.status <= 299 && token == nil {
		// A 2xx answer egress cannot read may still hold a token: never handed out unpersisted, never the vendor's words.
		call.exchanged(false, outcome)
		refuseRaw(errLoginAnswerUnreadable, "")
		return
	}
	// Persist first: no token leaves before the lane has written its family to the vault and acknowledged it, nor one
	// egress did not keep (a push removed the account or changed its sign-in while the call ran).
	if token != nil && (seq == 0 || !o.awaitPersisted(r.Context(), accountID, seq)) {
		call.persistFailed()
		o.recordTokenFailureIfUninstalled(accountID, errLoginPersistPending, seq)
		refuseRaw(errLoginPersistPending, "")
		return
	}
	// A session's code exchange counts once its family is in the vault (or the vendor refused it).
	call.exchanged(token != nil, outcome)
	entry.Error = forwardCode
	if forwardCode != "" && (capture.status == 0 || forwardCode == errClientWrite || forwardCode == errResponseRead) {
		// No whole answer: egress's own refusal, never a part of the vendor's.
		reply := forwardCode
		if !strings.HasPrefix(reply, "egress_") {
			reply = errUpstreamFailed
		}
		writeError(rec, http.StatusBadGateway, errorBody{Error: reply})
		return
	}
	for name, values := range capture.header {
		if http.CanonicalHeaderKey(name) == "Content-Length" {
			continue
		}
		for _, value := range values {
			rec.Header().Add(name, value)
		}
	}
	rec.Header().Set("Content-Length", strconv.Itoa(len(capture.body)))
	rec.WriteHeader(capture.status)
	_, _ = rec.Write(capture.body)
}

// loginRate counts each account's sign-in calls in a fixed one-minute window (-login-calls-per-minute).
type loginRate struct {
	perMinute int
	mu        sync.Mutex
	windows   map[string]*loginWindow
}

type loginWindow struct {
	start time.Time
	calls int
}

// take counts one call of the account at now: 0 when it may go, else the whole seconds until its window ends (at
// least 1), for Retry-After.
func (l *loginRate) take(accountID string, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == nil {
		l.windows = map[string]*loginWindow{}
	}
	w := l.windows[accountID]
	if w == nil || !now.Before(w.start.Add(time.Minute)) {
		// A new window: ended ones of other accounts go with it, so the map holds only accounts that called this minute.
		for id, other := range l.windows {
			if !now.Before(other.start.Add(time.Minute)) {
				delete(l.windows, id)
			}
		}
		l.windows[accountID] = &loginWindow{start: now, calls: 1}
		return 0
	}
	if w.calls < l.perMinute {
		w.calls++
		return 0
	}
	left := w.start.Add(time.Minute).Sub(now)
	seconds := int((left + time.Second - 1) / time.Second)
	return max(seconds, 1)
}

// loginSlots bounds the sign-in calls in flight (loginInFlightMax).
type loginSlots struct{ n atomic.Int32 }

func (s *loginSlots) take() bool {
	if s.n.Add(1) > loginInFlightMax {
		s.n.Add(-1)
		return false
	}
	return true
}

func (s *loginSlots) give() { s.n.Add(-1) }

// loginToken is a token exchange's result: the tokens and the ChatGPT account id its access token names, if any.
type loginToken struct {
	access, refresh string
	accountID       string
	expiresAt       int64
}

// readLoginToken reads a token exchange's answer by RFC 6749 §5.1's fields, the same for every vendor: an access
// token, an optional refresh token, expires_in, and OpenID Connect's id_token (only checked: egress keeps none). An
// answer with no usable token is `invalid_answer`; a member whose value is null is absent. The one claim serving
// needs, a ChatGPT token's account id (the `chatgpt_account_id` field the vendor-ops table reads), is taken from the
// access token, and required where the vendor's row says so (accountIDClaim).
func readLoginToken(answer []byte, accountIDClaim bool, now time.Time) (*loginToken, string) {
	value, ok := answerValue(answer)
	members, isObject := value.(map[string]any)
	if !ok || !isObject {
		return nil, loginCodeInvalidAnswer
	}
	access, _ := members["access_token"].(string)
	if !validCredentialValue(access) {
		return nil, loginCodeInvalidAnswer
	}
	token := &loginToken{access: access}
	for _, name := range []string{"refresh_token", "id_token"} {
		member := members[name]
		if member == nil {
			continue
		}
		text, isText := member.(string)
		if !isText || text == "" {
			return nil, loginCodeInvalidAnswer
		}
		if name == "refresh_token" {
			if !validCredentialValue(text) {
				return nil, loginCodeInvalidAnswer
			}
			token.refresh = text
		}
	}
	var claimed bool
	token.accountID, claimed = codexClaimAccountID("Bearer " + access)
	if accountIDClaim && !claimed {
		return nil, loginCodeInvalidAnswer
	}
	if expires := members["expires_in"]; expires != nil {
		number, isNumber := expires.(json.Number)
		seconds, err := number.Int64()
		if !isNumber || err != nil || seconds <= 0 || seconds > 366*86400 {
			return nil, loginCodeInvalidAnswer
		}
		token.expiresAt = now.Unix() + seconds
	}
	if token.expiresAt == 0 {
		token.expiresAt = jwtExpiry(access)
	}
	return token, ""
}

// recordTokenFailure records a pre-vendor refusal or persist timeout on a token-endpoint call against the account's
// login pacing (account.login for password accounts; signInState.records for non-password subscription accounts).
func (o *stackOps) recordTokenFailure(accountID, code string) {
	o.recordTokenFailureIfUninstalled(accountID, code, 0)
}

// recordTokenFailureIfUninstalled records code unless seq is non-zero and already installed (closing the race where
// delayed ack installs seq right as awaitPersisted times out). Updates signInState.records in memory under o.mu before
// writing sign-in-records.json outside o.mu (matching put and ack).
func (o *stackOps) recordTokenFailureIfUninstalled(accountID, code string, seq uint64) {
	if o == nil {
		return
	}
	outcome, ok := loginRefusalOutcome(code)
	if !ok {
		return
	}
	now := o.now()
	o.mu.Lock()
	if o.leaseEnded(now) {
		o.dropForLeaseLocked()
		o.mu.Unlock()
		return
	}
	account := o.accounts[accountID]
	if account == nil {
		o.mu.Unlock()
		return
	}
	if seq != 0 && account.token != nil && account.token.seq == seq {
		o.mu.Unlock()
		return
	}
	if l := account.login; l != nil {
		if l.failures < loginPacingFailuresMax {
			l.failures++
		}
		l.last = &loginOutcome{outcome: "failed", code: outcome, at: now}
		o.mu.Unlock()
		return
	}
	var st *signInState
	if subscriptionAccount(account) && o.srv != nil && o.srv.signIn != nil {
		st = o.srv.signIn
		st.recordFailureMem(accountID, outcome, now)
	}
	o.mu.Unlock()
	if st != nil {
		st.saveRecords()
	}
}

// recordTokenFailureIfTokenCall records code when (method, host, rawPath) is a token-endpoint attempt for accountID.
func (o *stackOps) recordTokenFailureIfTokenCall(accountID, method, host, rawPath, code string) {
	if o == nil {
		return
	}
	now := o.now()
	o.mu.Lock()
	if o.leaseEnded(now) {
		o.dropForLeaseLocked()
		o.mu.Unlock()
		return
	}
	account := o.accounts[accountID]
	if account == nil {
		o.mu.Unlock()
		return
	}
	vendor, password := account.vendor, account.login != nil
	o.mu.Unlock()
	if isTokenAttempt(vendor, password, method, host, rawPath) {
		o.recordTokenFailure(accountID, code)
	}
}

// recordLogin keeps a token exchange's outcome and installs its token, unless a push removed the account or changed its
// identity while the call ran, or sealed a refresh token other than the one the account held as the call went out
// (`basis`): a family refreshed from the old refresh token must not cover the maintainer's new token, so only the
// pacing counts it (a re-seal of the same tokens, or a password account's lease renewal, changes nothing). A
// refusal of a refresh token (`rejected`) marks the account as needing a sign-in until a token replaces it. It answers
// the token's family's seq (0: no token, or not kept).
func (o *stackOps) recordLogin(accountID, username, basis string, token *loginToken, outcome string, rejected, isRefresh bool) uint64 {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.leaseEnded(now) {
		o.dropForLeaseLocked()
		return 0
	}
	account := o.heldLocked(accountID)
	// A proxied account without a sealed sign-in has username "" (signin_proxy.go).
	if account == nil || (account.login == nil) != (username == "") || (account.login != nil && account.login.username != username) {
		return 0
	}
	if token == nil {
		if l := account.login; l != nil {
			if l.failures < loginPacingFailuresMax {
				l.failures++
			}
			l.last = &loginOutcome{outcome: "failed", code: outcome, at: now}
		}
		if rejected && currentRefresh(account) == basis {
			account.rejected = true
			// A refused refresh means a revoked access token cannot recover by itself: the account is held, now or
			// at its next token_revoked (stack_cooling.go refreshRefused). The health lock is a leaf, taken here under o.mu.
			if o.srv != nil && o.srv.stack != nil && o.srv.stack.health != nil {
				o.srv.stack.health.refreshRefused(accountID, now.UnixMilli())
			}
		}
		return 0
	}
	if currentRefresh(account) != basis || (isRefresh && account.pending != nil) {
		// The sealed/current refresh token changed or another pending family already awaits persistence; discard this
		// family without overwriting account.pending, clearing prior failure telemetry, or stamping a spurious lastOK
		// (caller surfaces 503 login_persist_pending).
		return 0
	}
	return o.installLoginTokenLocked(account, token, now, isRefresh)
}

// installLoginTokenLocked makes a sign-in's or refresh's tokens the account's: an own-call token (stack_ops.go), which
// the lane reads at `GET /v1/stack/ops/tokens` and serves through /credentials. For a refresh_token grant (`isRefresh`)
// whose vendor answer omitted refresh_token (allowed by RFC 6749 §6), family.login is false and the account's current
// refresh_token is preserved in both memory and vault; for an authorization_code sign-in (`!isRefresh`), family.login
// is true so omitting refresh_token clears any previous refresh_token cleanly. Persist first (stack_persist.go): the
// family is pending until the lane acknowledges it; password-account ok pacing is deferred until installation so a
// timed-out persist never clears a failure streak or stamps a spurious last_ok_hour_ms.
func (o *stackOps) installLoginTokenLocked(account *opsAccount, token *loginToken, now time.Time, isRefresh bool) uint64 {
	o.tokenSeq++
	refresh := token.refresh
	if isRefresh && refresh == "" {
		refresh = currentRefresh(account)
	}
	family := &opsToken{seq: o.tokenSeq, basedOn: account.credentialVersion, access: token.access, refresh: refresh, expiresAt: token.expiresAt,
		login: !isRefresh, accountID: token.accountID}
	account.rejected = false
	if o.persistFirst {
		account.pending = family
		o.noteTokenLocked(account)
		return family.seq
	}
	o.installLoginFamilyLocked(account, family, now)
	return family.seq
}

// installLoginFamilyLocked puts a token family in use: its access token, ChatGPT account id, refresh token (a sign-in
// without one clears any old refresh token; a refresh without one preserves the existing refresh token), its expiry,
// its upkeep schedule, and (for password accounts) its ok pacing once installed.
func (o *stackOps) installLoginFamilyLocked(account *opsAccount, family *opsToken, now time.Time) {
	account.token = family
	account.rejected = false
	o.noteRenewalLocked(account.id, now, func(f *renewalFacts) { f.vendorError, f.authRefusal = "", "" })
	account.fields["access_token"] = family.access
	if family.accountID != "" {
		account.fields["chatgpt_account_id"] = family.accountID
	}
	if family.refresh != "" {
		account.fields["refresh_token"] = family.refresh
	} else if family.login {
		delete(account.fields, "refresh_token")
	}
	account.expiresAt = family.expiresAt
	o.noteTokenLocked(account)
	if l := account.login; l != nil {
		l.failures = 0
		l.last = &loginOutcome{outcome: "ok", at: now}
		l.lastOK = now
	}
	o.scheduleLocked(account, now)
	// A renewed token: a refused refresh is forgotten, and a held account retests itself with the new token, off every
	// request path (stack_retest.go). The health lock is a leaf, taken here under o.mu.
	if o.srv != nil && o.srv.stack != nil && o.srv.stack.health != nil {
		o.srv.stack.health.tokenRenewed(account.id)
	}
	if !o.retestLocked(account, family) && family.login && o.srv != nil && o.srv.stack != nil && o.srv.stack.health != nil {
		o.srv.stack.health.authResign(account.id)
	}
}

// ------------------------------------------------------------------------------------------- the views

// opsLoginView is a password account's sign-in in the container's view (`GET /v1/relay/account-state`): its state,
// how the last token exchange went, and the sealed sign-in itself, for software that signs in with the values rather
// than with the placeholders. The view is the container's alone (the relay listener), as its config document is.
type opsLoginView struct {
	State      string           `json:"state"`
	Username   string           `json:"username,omitempty"`
	Password   string           `json:"password,omitempty"`
	TOTPSecret *string          `json:"totp_secret"`
	Failures   int              `json:"failures"`
	Last       *opsLoginLastRun `json:"last"`
	// ProxyURL, Session and Token (signin_session.go): the account's sign-in proxy URL, the open sign-in session, and
	// the token family egress holds.
	ProxyURL *string            `json:"proxy_url,omitempty"`
	Session  *loginSessionState `json:"session"`
	Token    *loginTokenState   `json:"token,omitempty"`
	// PendingPersist (persist first, stack_persist.go): a new token family waits for the lane to write it; the token in
	// use is the old one.
	PendingPersist bool `json:"pending_persist,omitempty"`
}

type opsLoginLastRun struct {
	Outcome string  `json:"outcome"`
	Code    *string `json:"code"`
	AtMS    int64   `json:"at_ms"`
}

func (o *stackOps) loginViewLocked(account *opsAccount, now time.Time) *opsLoginView {
	view := o.signInViewLocked(account, o.passwordLoginViewLocked(account, now), now)
	if view != nil && account.pending != nil {
		view.PendingPersist = true
	}
	return view
}

func (o *stackOps) passwordLoginViewLocked(account *opsAccount, now time.Time) *opsLoginView {
	l := account.login
	if l == nil {
		return nil
	}
	view := &opsLoginView{State: o.loginState(account, now), Username: l.username, Password: l.password, Failures: l.failures}
	if l.totpText != "" {
		secret := l.totpText
		view.TOTPSecret = &secret
	}
	if l.last != nil {
		view.Last = &opsLoginLastRun{Outcome: l.last.outcome, AtMS: l.last.at.UnixMilli()}
		if l.last.code != "" {
			code := l.last.code
			view.Last.Code = &code
		}
	}
	return view
}

// opsLoginHealth is a subscription/password account's sign-in as `GET /v1/stack/health` carries it to the entry, which
// reports it to Gray: who signs in (the relay's software, in the VM), the state, the last token exchange and the last
// successful one to the hour (the container chooses when it signs in: relay-changes-v2 V8), and a boolean indicating
// whether egress holds a non-empty refresh_token. No value in it is a credential.
type opsLoginHealth struct {
	By              string            `json:"by"`
	State           string            `json:"state"`
	Failures        int               `json:"failures"`
	Last            *opsLoginLastHour `json:"last"`
	LastOKHourMS    *int64            `json:"last_ok_hour_ms"`
	HasRefreshToken bool              `json:"has_refresh_token"`
	// The rest is stack_renewals.go's; each absent when there is nothing to say.
	VendorError string          `json:"vendor_error,omitempty"`
	LostAnswers uint32          `json:"lost_answers,omitempty"`
	Renewals    []opsVendorCall `json:"renewals,omitempty"`
	ConfirmTest *opsVendorCall  `json:"confirm_test,omitempty"`
	AuthRefusal string          `json:"auth_refusal,omitempty"`
}

func hasRefreshToken(account *opsAccount) bool {
	return account != nil && strings.TrimSpace(currentRefresh(account)) != ""
}

type opsLoginLastHour struct {
	Outcome string  `json:"outcome"`
	Code    *string `json:"code"`
	HourMS  int64   `json:"hour_ms"`
}

func floorHour(at time.Time) int64 {
	ms := at.UnixMilli()
	return ms - ms%3_600_000
}

func (o *stackOps) loginHealth() map[string]*opsLoginHealth {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.leaseEnded(now) {
		o.dropForLeaseLocked()
	}
	out := map[string]*opsLoginHealth{}
	for id, account := range o.accounts {
		l := account.login
		if l == nil {
			// A subscription account the relay signs in through the proxy (signin_session.go signInHealthLocked).
			if view := o.signInHealthLocked(account, now); view != nil {
				out[id] = view
			}
			continue
		}
		view := &opsLoginHealth{By: "relay", State: o.loginState(account, now), Failures: l.failures, HasRefreshToken: hasRefreshToken(account)}
		if l.last != nil {
			view.Last = &opsLoginLastHour{Outcome: l.last.outcome, HourMS: floorHour(l.last.at)}
			if l.last.code != "" {
				code := l.last.code
				view.Last.Code = &code
			}
		}
		if !l.lastOK.IsZero() {
			hour := floorHour(l.lastOK)
			view.LastOKHourMS = &hour
		}
		o.renewals[id].told(now).tell(view)
		out[id] = view
	}
	return out
}
