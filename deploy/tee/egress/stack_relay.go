package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// stackRequestHeader carries the entry's rid through the relay container to egress (S16, S21.3). It is
// removed before the vendor call.
const stackRequestHeader = "X-Gray-Request"

// serveRelay is the relay listener's handler (S14, S16): relay calls under the three vendor prefixes and
// nothing else, so the control API is not reachable from the relay's network.
func (s *server) serveRelay(w http.ResponseWriter, r *http.Request) {
	s.handled(w, r, s.relayCall)
}

// stackProtocolRoutes is S16's route check: the one raw path each registered protocol may call for each account
// vendor, always with POST, so a rid cannot be spent on another endpoint (design §5.4: a Messages rid on
// count_tokens). The protocol names are @gray/protocol's serde names, the three the S18 check
// (gray-lane-rewrites-v1) knows; a registration naming another is refused. The query is not part of the route.
var stackProtocolRoutes = map[string]map[string]string{
	"anthropic_messages": {"anthropic": "/anthropic/v1/messages"},
	"open_ai_chat": withCompat(map[string]string{"openai": "/openai/v1/chat/completions"}, false,
		func(v openAICompatibleVendor) string { return compatRouteName(v.id) + v.chatPath }),
	"open_ai_responses": {"openai": "/openai/v1/responses", "chatgpt_codex": "/chatgpt/backend-api/codex/responses"},
}

// stackExpectedRoute returns the one raw path a registered rid may call: /anthropic/v1/messages/count_tokens
// only when countTokens is true for Anthropic Messages, and stackProtocolRoutes[protocol][vendor] when false.
// This keeps Messages and count_tokens rids mutually isolated in both directions.
func stackExpectedRoute(protocol, vendor string, countTokens bool) string {
	if countTokens {
		if protocol == protocolAnthropicMessages && vendor == "anthropic" {
			return "/anthropic/v1/messages/count_tokens"
		}
		return ""
	}
	return stackProtocolRoutes[protocol][vendor]
}

// relayCall runs S16's checks, then the vendor call exactly as a direct one (pinned route, system roots, the
// account's proxy). Every call that names a live rid is numbered; a numbered refusal is a `refused` record and
// an accepted call an `attempt` record (S17). A refusal before the rid is known, or past attempts_max, writes
// nothing to any feed. The route check comes before the body is read: S18 compares bodies of one endpoint.
func (s *server) relayCall(rec *responseRecorder, r *http.Request, entry *requestLog) {
	// A write deadline an earlier call on this keep-alive connection set must not cut this one's answer.
	controller := http.NewResponseController(rec)
	_ = controller.SetWriteDeadline(time.Time{})
	// Design §4.4: the peer mode is the entry's alone, and so are the endpoint routes (lane-provider-routes.md §4.3)
	// and attested external upstreams (attested_upstream.go). Their paths are refused here by name, before every
	// other rule and whether or not the corresponding flag is set, so no change to the vendor routes can open them
	// to the relay.
	if path := rawPathOf(r); isPeerPath(path) || isRoutePath(path) || isAttestedPath(path) || isFidesPath(path) {
		entry.Error = errRouteRefused
		writeRefusal(rec, errRouteRefused)
		return
	}
	plan, code := planTarget(r, false)
	entry.Route = plan.route.name
	if code != "" {
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	var req *stackRequest
	if values := r.Header.Values(stackRequestHeader); len(values) == 1 && validRID(values[0]) {
		req = s.stack.lookup(values[0])
	}
	if req == nil {
		s.stack.health.requestUnknown.Add(1)
		entry.Error = errStackRequestUnknown
		writeRefusal(rec, errStackRequestUnknown)
		return
	}
	// S32: nothing of this call is written to the relay after its rid's deadline, so a relay that stops reading
	// holds no budget past the rid.
	_ = controller.SetWriteDeadline(req.expiresAt)
	// resolved is the call's account once the credential check passed; a refusal after it names the account.
	// cooled is the entry a stack_account_cooling refusal answers with.
	var resolved *stackAccount
	var cooled *coolingEntry
	var cooledFromPacing bool
	var cooledCapMS int64
	var refusalDetail string
	var refusalToolClass string
	var refusalToolsURLSubfields bool
	var refusalCheckFailed bool
	var refusalRestoredMedia bool
	refuse := func(code, path, header string) {
		record := feedRefused{T: "refused", Code: code, Path: path, Header: header,
			Class: stackRefusalClass(code, resolved != nil && resolved.spec != nil)}
		if code == errStackRewriteRefused {
			if refusalToolClass != "" {
				record.ToolClass = refusalToolClass
			}
			if refusalToolsURLSubfields {
				record.ToolsURLSubfields = true
			}
			if refusalCheckFailed && path == "" {
				record.CheckFailed = true
				record.Class = classGrayEnded
			}
			record.RestoredMedia = refusalRestoredMedia
		}
		if resolved != nil {
			record.AccountID, record.ProxyID = &resolved.id, resolved.proxyID
		}
		if code == errStackAccountCooling && cooled != nil {
			if cooled.ruleID == stackProxyDownRule {
				// Refused for its proxy, not for a limit: the relay's capacity is not short (S34's class says whose it is).
				record.Class = classProxyRest
			}
			record.CoolingKind = coolingRefusalKind(cooled, cooledFromPacing)
			record.RetryAfterMS = coolingRetryAfterMS(cooled, cooledFromPacing, cooledCapMS, s.stack.now().UnixMilli())
		}
		req.refused(record)
		entry.Error = code
		switch code {
		case errStackRewriteRefused:
			writeRewriteRefusal(rec, path)
		case errStackHeaderRefused, errStackIdentityMismatch:
			writeHeaderRefusal(rec, code, header)
		case errStackHighRiskBetaRefused:
			writeBetaRefusal(rec, header, refusalDetail)
		case errStackAccountCooling:
			writeCoolingRefusal(rec, cooled, s.stack.now())
		default:
			writeRefusal(rec, code)
		}
	}

	// Strip hop-by-hop headers BEFORE extracting credentials or injecting Chatgpt-Account-Id, so a
	// malicious relay cannot use Connection header smuggling to strip auth headers after validation.
	// Protected auth headers are also immune to Connection stripping in stripHopByHop.
	relayHeader := outboundHeader(r.Header)
	relayHeader.Del(stackRequestHeader)

	// S15, S38: the credential names the account, and its header form the credential type, which must be the
	// row's when the row names one. A Codex account id egress takes from the token is in relayHeader from here on.
	credential, ok := stackCredential(plan.route, relayHeader)
	account, known := s.stack.account(credential)
	callType := stackCallCredentialType(plan.route.name, relayHeader)
	knownAccount := ok && known && stackVendors[account.vendor] == plan.route.name && (account.credentialType == "" || account.credentialType == callType)
	// The request target is the registered one (S16, S32): the rid's vendor, POST on its protocol's path, and
	// the client's query byte for byte.
	expectedRoute := stackExpectedRoute(req.protocol, req.vendor, req.countTokens)
	registered := account.vendor == req.vendor && r.Method == http.MethodPost && expectedRoute != "" && rawPathOf(r) == expectedRoute &&
		r.URL.RawQuery == req.query
	// The account names the proxy; the relay cannot choose or add one.
	namesProxy := len(r.Header.Values(egressHeader)) != 0
	// The count and the client's check are one step, after the lookups that need neither (stack_clients.go): a call that
	// is well formed on an account that does not take the client is no attempt. Any other call counts, refused or not, so
	// a relay cannot grow the feed by calling.
	clientRefusedOn := ""
	if knownAccount && registered && !namesProxy && !account.takes(req.caller) {
		clientRefusedOn = account.id
	}
	switch req.admitCall(clientRefusedOn) {
	case callExceeded:
		// Without a record, and a credential or a proxy header of its own is still what the relay is told of.
		if !knownAccount || namesProxy {
			entry.Error = errStackCredentialUnknown
			if knownAccount {
				entry.Error = errSpecRefused
			}
			writeRefusal(rec, entry.Error)
			return
		}
		s.stack.health.attemptsExceeded.Add(1)
		entry.Error = errStackAttemptsExceeded
		writeRefusal(rec, errStackAttemptsExceeded)
		return
	case callClientsExceeded:
		// Not in the counter: the relay broke no rule it can read there.
		entry.Error = errStackAttemptsExceeded
		writeRefusal(rec, errStackAttemptsExceeded)
		return
	case callClientRefused:
		s.stack.health.clientRefused(account.id)
		dropBody(req.ctx, controller, r.Body, s.cfg.maxBodyBytes)
		entry.Error = errStackAccountClientRefused
		writeRefusal(rec, errStackAccountClientRefused)
		return
	case callCounted:
	}
	checkSlotHeld := true
	defer func() {
		if checkSlotHeld {
			req.finishCheck()
		}
	}()
	if !knownAccount {
		refuse(errStackCredentialUnknown, "", "")
		return
	}
	account.credentialType = callType
	resolved = &account
	if namesProxy {
		refuse(errSpecRefused, "", "")
		return
	}
	if !registered {
		refuse(errStackRouteRefused, "", "")
		return
	}
	// S40: an account, or the account × the rid's upstream model, with an enforced cooling entry is refused here,
	// after the route and before the budget, the headers and the body; the call counts toward attempts_max.
	if cooled = s.stack.coolingRefusal(account.id, req.model, req.caller); cooled != nil {
		refuse(errStackAccountCooling, "", "")
		return
	}
	// The call's share of the budget (S17), until it returns: egress's copy of its headers, forward's copy
	// buffer and a direct call's HTTP/2 window (relayCallBytes). Its body has holds of its own, in the stack
	// budget and in the in-flight body budget, which letGo gives back once the vendor has the body and its
	// answer's head came (sentBody), so a streamed answer of up to an hour does not pin the request it answers.
	// letGo may run on the transport's goroutine after forward returned, hence the holds apart from hold and the
	// once.
	hold := stackHold{budget: &s.stack.budget}
	defer hold.free()
	bodyStack := stackHold{budget: &s.stack.budget}
	bHold := bodyHold{budget: &s.bodyBudget, largeGate: &s.largeBodies}
	letGo := sync.OnceFunc(func() {
		bodyStack.free()
		bHold.free()
	})
	defer letGo()
	// A call in a vendor tunnel routes through s.mirror (HTTP/2 with dynamic StreamBudget when hello.h2,
	// or HTTP/1.1 otherwise). On mirrored HTTP/2, unread response DATA chunks are charged dynamically in
	// stdhttp2's dataBuffer, so upfront reservation is only the frame read buffer (mirrorUpfrontBytes);
	// on non-mirrored HTTP/2 (stdlib net/http, both direct and per-proxy pooled), upfront reservation is
	// relayDirectStreamWindow (64 KiB).
	hello := mirroredHelloOf(r.Context())
	var window int64
	mirroredH2Dynamic := false
	switch {
	case hello != nil && s.mirror != nil:
		if hello.h2 {
			if s.mirror.streamBudget != nil {
				window = mirrorUpfrontBytes(s.cfg, hello)
				mirroredH2Dynamic = true
			} else {
				window = mirrorStreamWindow(s.cfg, hello)
			}
		}
	default:
		window = relayDirectStreamWindow
	}
	callBytes := max(headerBytes(r.Header), headerBytes(relayHeader)) + relayCallBytes(window)
	dialLimit := s.stack.dialLimit
	if mirroredH2Dynamic {
		dialLimit = s.stack.dialLimitMirroredH2
	}
	if !hold.growWithin(callBytes, dialLimit) {
		waitCtx, waitCancel := s.stack.lease.withContext(r.Context())
		stopReqWait := context.AfterFunc(req.ctx, waitCancel)
		admitted := hold.growWithWait(waitCtx, callBytes, dialLimit, s.stack.dialWaitUntil(req.expiresAt), s.stack.dialQueueMax)
		stopReqWait()
		waitCancel()
		if !admitted {
			if req.ctx.Err() != nil {
				s.stack.health.requestUnknown.Add(1)
				entry.Error = errStackRequestUnknown
				writeRefusal(rec, errStackRequestUnknown)
				return
			}
			if s.stack.leaseEnded() {
				refuse(errStackCredentialUnknown, "", "")
				return
			}
			refuse(errEgressLimit, "", "")
			return
		}
	}
	if mirroredH2Dynamic {
		s.stack.activeMirroredH2.Add(1)
		defer func() {
			s.stack.activeMirroredH2.Add(-1)
			s.stack.budget.notify()
		}()
	}
	oauth := plan.route.name == "/anthropic" && callType == "oauth_access_token"
	// The relay's header values reach the vendor, each change recorded (stack_changes.go), for every customer; `relay_changes`
	// decides the body's rule, and whether the customer's own behaviour headers may change (stack_headers.go).
	relayChanges := stackRelayChangesOn(req.rewrite)
	if name := stackHeaderRefusal(plan.route, req, relayHeader, !relayChanges, oauth, false); name != "" {
		refuse(errStackHeaderRefused, "", refusedHeaderName(name))
		return
	}
	// P1-280: gate both new beta restrictions behind the same observe/enforce switch (-stack-enforce-high-risk-beta):
	//   - relay_changes: "exclude" (!relayChanges): strict check on relay-added beta values and client-absent beta
	//     headers. Step 1 (default false) preserves main's allow behaviour while logging and counting hits; Step 2
	//     (true) refuses with 422 stack_header_refused.
	//   - relay_changes: "allow" (relayChanges): closed high-risk anthropic-beta blocklist. Step 1 (default false)
	//     observes and logs closed rule/category counters without rejecting; Step 2 (true) refuses with 422
	//     stack_high_risk_beta_refused.
	if !relayChanges {
		if additions := stackExcludeBetaAdditions(req, relayHeader, oauth); len(additions) > 0 {
			mode := "observe"
			if s.cfg.stackEnforceHighRiskBeta {
				mode = "enforce"
			}
			for _, addition := range additions {
				for _, token := range addition.values {
					valueID, valueHash := classifyExcludeBetaValue(addition.header, token)
					keyCount, totalCount := s.stack.excludeBetas.record(account.id, addition.header, valueID)
					s.logExcludeBeta(mode, account.id, req.vendor, addition.header, valueID, valueHash, addition.clientAbsent, keyCount, totalCount)
				}
			}
			if s.cfg.stackEnforceHighRiskBeta {
				s.stack.health.excludeBetaRefused.Add(1)
				refuse(errStackHeaderRefused, "", refusedHeaderName(additions[0].header))
				return
			}
			s.stack.health.excludeBetaObserved.Add(1)
		}
	} else {
		if matches := stackRelayHighRiskBetas(req, relayHeader, oauth); len(matches) > 0 {
			mode := "observe"
			if s.cfg.stackEnforceHighRiskBeta {
				mode = "enforce"
			}
			for _, rule := range matches {
				keyCount, totalCount := s.stack.highRiskBetas.record(account.id, rule.ID)
				s.logHighRiskBeta(mode, account.id, rule, keyCount, totalCount)
			}
			if s.cfg.stackEnforceHighRiskBeta {
				s.stack.health.highRiskBetaRefused.Add(1)
				refusalDetail = highRiskBetaRefusalDetail(matches[0])
				refuse(errStackHighRiskBetaRefused, "", refusedHeaderName(stackHighRiskBetaHeader))
				return
			}
			s.stack.health.highRiskBetaObserved.Add(1)
		}
	}
	// The body is read under the rid and the KMS lease: when either ends, the read stops then (its connection's read
	// deadline is set to now, bodyReadCut), so a relay that sends slowly holds no body past the rid whose bytes went
	// back with it.
	readCtx, readDone := s.stack.lease.withContext(req.ctx)
	cut := cutBodyReadOn(readCtx, controller.SetReadDeadline)
	body, readBytes, err := readHeldBody(r, s.cfg.maxBodyBytes, &bodyStack, &bHold)
	readCut := cut.finish()
	readDone()
	entry.RequestBytes = readBytes
	if req.ctx.Err() != nil {
		// The rid ended: its feed takes no record, as for a call that names it afterwards.
		s.stack.health.requestUnknown.Add(1)
		entry.Error = errStackRequestUnknown
		writeRefusal(rec, errStackRequestUnknown)
		return
	}
	// Re-check the KMS lease after reading the relay body, before accepting an attempt or dialing the vendor. A read
	// the lease's end cut is refused for it, not for the body it cut, even when a renewal has come since: its expired
	// read deadline is on the connection, so the call cannot go on (bodyReadCut). With the rid alive, only the lease's
	// end cancels readCtx (stack_lease.go: onTimer, setUntil, withContext), readDone coming after finish.
	if readCut || s.stack.leaseEnded() {
		refuse(errStackCredentialUnknown, "", "")
		return
	}
	if errors.Is(err, errStackBudget) || errors.Is(err, errBodyBudgetExceeded) || errors.Is(err, errLargeBodyCapExceeded) {
		refuse(errEgressLimit, "", "")
		return
	}
	if code := bodyReadCode(err); code != "" {
		refuse(code, "", "")
		return
	}
	bodySHA256 := sha256Hex(body)
	var (
		accepted         stackAcceptance
		bodyMeta         *stackBodyChangesMeta
		appendedTexts    []stackAppendedText
		attemptModel     *stackAttemptModel
		attemptCommitted *stackCommittedCheck
	)
	received, committed, receivedReleased, ridClosed := req.snapshotReceived()
	if ridClosed {
		// The rid ended in the window between the ctx check and snapshotReceived: leave no feed record.
		s.stack.health.requestUnknown.Add(1)
		entry.Error = errStackRequestUnknown
		writeRefusal(rec, errStackRequestUnknown)
		return
	}
	if receivedReleased {
		if committed == nil || bodySHA256 != committed.bodySHA256 {
			// req.received was intentionally released once an earlier attempt received a 2xx vendor response
			// head, so egress cannot re-run S18 against the customer's original body. Fail closed with 409
			// stack_request_committed and zero vendor contact, and emit no `refused` feed record (like
			// stack_attempts_exceeded and stack_request_unknown): emitting stack_rewrite_refused would falsely
			// blame the relay with class relay_refused, while adding a new code to `refused` feed records would
			// break @gray/attest's closed STACK_CHECK_REFUSAL_CODES, @gray/lane-wire's STACK_TRACE_REFUSAL_CODES,
			// and published gray-lane-verify receipts.
			entry.Error = errStackRequestCommitted
			writeRefusal(rec, errStackRequestCommitted)
			return
		}
		accepted = committed.accepted
		bodyMeta = committed.bodyMeta
		appendedTexts = committed.appendedTexts
		attemptModel = committed.model
		attemptCommitted = committed
	} else {
		var (
			answer         json.RawMessage
			refusedPath    string
			detail         stackCheckDetail
			hasCheckDetail bool
		)
		if s.stack.checkDetailed != nil {
			detail, refusedPath, err = s.stack.checkDetailed(req.protocol, received, body, req.rewrite)
			answer = detail.answer
			hasCheckDetail = true
		} else {
			answer, refusedPath, err = s.stack.check(req.protocol, received, body, req.rewrite)
		}
		var compatToolsRefusal bool
		if err == nil && refusedPath == "" {
			// An OpenAI-compatible vendor's own kept members and tool types, on top of the protocol's (vendors.go).
			refusedPath = compatKeptRefusal(plan.route.name, received, body)
			compatToolsRefusal = strings.HasPrefix(refusedPath, "/tools/")
		}
		// Drop the local reference to received's backing array before dialing or streaming so GC can reclaim
		// it as soon as finishCheck or a 2xx response releases req.received.
		received = nil
		if err != nil || refusedPath != "" {
			if err == nil {
				if hasCheckDetail {
					refusalToolClass = detail.refusedToolClass
					refusalToolsURLSubfields = detail.toolsURLSubfields
				}
				if compatToolsRefusal {
					refusalToolsURLSubfields = true
				}
			}
			refusalCheckFailed = stackCheckFailedOnGray(err)
			refusalRestoredMedia = errors.Is(err, errStackRestoredMedia)
			refuse(errStackRewriteRefused, refusedPath, "")
			return
		}
		// The two arrays go into the record as they are; any other answer is a check that failed.
		var ok bool
		accepted, ok = parseStackAcceptance(answer)
		if !ok {
			// The check answered other than its acceptance: Gray's own failure, not the relay's body.
			refusalCheckFailed = true
			refuse(errStackRewriteRefused, "", "")
			return
		}
		if hasCheckDetail {
			bodyMeta = detail.bodyChangesMeta
			appendedTexts = detail.appendedTexts
			attemptModel = detail.model
		}
		attemptCommitted = &stackCommittedCheck{
			bodySHA256:    bodySHA256,
			accepted:      accepted,
			bodyMeta:      bodyMeta,
			appendedTexts: appendedTexts,
			model:         attemptModel,
		}
	}
	if checkSlotHeld {
		checkSlotHeld = false
		req.finishCheck()
	}

	// Gray's own header set, the client's own headers among it (S32a, 2026-11-18), then each header the relay sent in its
	// place, recorded as the relay's change, then
	// the relay's own content type and coding preference (stack_coding.go: egress decodes the answer for its digests).
	baseHeader := stackVendorHeader(plan.route, relayHeader, req.headers, oauth)
	header, headerChanges := stackRelayHeader(plan.route, baseHeader, relayHeader, oauth)
	headerChanges = stackRelayFraming(header, relayHeader, headerChanges)
	changed, changesOverflow := encodeStackChangedWithOverflow(accepted.Changed, bodyMeta, headerChanges, baseHeader, header, relayHeader, accepted.ForwardedJCSSHA256)
	if !hold.grow(headerBytes(header)) {
		refuse(errEgressLimit, "", "")
		return
	}
	plan.spec = account.spec
	tlsHello := ""
	if hello != nil {
		tlsHello = stackTLSHelloRelay
	}
	// Pre-dial pacing cap (stack_pacing.go): enforce per-account max_concurrency and sliding request windows
	// before writing an `attempt` record or dialing the vendor. Refusals answer 429 stack_account_cooling with
	// no dialed attempt so the gateway treats them as relay_declined with zero breaker/ranking/usage penalty.
	// A token count has slots of its own and takes none of the answers'.
	acquire := s.stack.pacing.acquire
	if req.countTokens {
		acquire = s.stack.pacing.acquireCount
	}
	pacingTicket, pacingRefused := acquire(account)
	if pacingRefused != nil {
		cooled = pacingRefused.coolingEntry()
		cooledFromPacing = true
		cooledCapMS = pacingRefused.maxCapMS
		s.logPacingRefusal(pacingRefused)
		refuse(errStackAccountCooling, "", "")
		return
	}
	defer pacingTicket.release()
	attempt, code := req.begin(feedAttempt{
		T:               "attempt",
		AccountID:       account.id,
		ProxyID:         account.proxyID,
		Method:          r.Method,
		Path:            plan.target.Opaque,
		QuerySHA256:     sha256Hex([]byte(plan.target.RawQuery)),
		HeadersSHA256:   headersSHA256(header),
		BodySHA256:      bodySHA256,
		BodyJCSSHA256:   accepted.ForwardedJCSSHA256,
		Ops:             accepted.Ops,
		Appended:        accepted.Appended,
		Changed:         changed,
		ChangesOverflow: changesOverflow,
		AppendedTexts:   appendedTexts,
		Model:           attemptModel,
		TLSHello:        tlsHello,
	})
	switch code {
	case errEgressLimit:
		pacingTicket.rollback()
		refuse(code, "", "")
		return
	case errStackRequestUnknown:
		pacingTicket.rollback()
		s.stack.health.requestUnknown.Add(1)
		entry.Error = code
		writeRefusal(rec, code)
		return
	}
	// docs/design/relay-debug-sharing.md: the body as the vendor gets it, for a registration that asked for it.
	req.recordForwarded(attempt.n, body)
	s.stack.health.relayChanges(accepted.Changed, len(headerChanges) > 0)
	// The vendor call ends with the relay's connection, with the rid, or with the KMS lease, whichever ends first.
	ctx, cancel := s.stack.lease.withContext(r.Context())
	defer cancel()
	stop := context.AfterFunc(req.ctx, cancel)
	defer stop()
	observer := &attemptObserver{stack: s.stack, req: req, attempt: attempt, account: account, credHash: credential, route: plan.route,
		relay: r.Context(), committed: attemptCommitted, dispatchedAt: s.stack.now(), hold: stackHold{budget: &s.stack.budget}}
	defer func() {
		if observer.decoder != nil {
			observer.decoder.close()
			observer.decoder = nil
		}
		observer.hold.free()
	}()
	if !req.countTokens && largeStream(body) {
		observer.large, observer.said = true, s.logSilent
	}
	fwdBody := body
	body = nil
	entry.Error = s.forward(ctx, s.relayClient, rec, r.Method, plan, header, fwdBody, letGo, observer)
	switch entry.Error {
	case errConnectFailed, errProxyFailed, errTLSFailed, errInternal:
		// Pre-connect failure: zero bytes reached the vendor, so return the sliding-window quota
		// as well as the concurrency slot.
		pacingTicket.rollback()
	}
	if entry.Error == errEgressLimit || entry.Error == errResponseRead {
		// S17: an answer egress could not hold or read whole is cut, not ended: the connection closes (in an HTTP/2
		// tunnel, the call's stream is reset) without the response's end, so the relay cannot take what it got for the
		// whole answer.
		panic(http.ErrAbortHandler)
	}
	if entry.Error == "" && observer.full {
		// S38: a cooling entry this answer called for did not fit; the answer itself went through.
		entry.Error = errStackCoolingFull
	}
}

// bodyReadCut stops a relay call's body read when ctx ends (the rid's or the KMS lease's) by setting the connection's
// read deadline to now, and never once the read has returned. context.AfterFunc's stop does not wait for a callback
// that has already started, and a deadline set after the read would end the call: on HTTP/1 net/http starts its
// background read when the body's last bytes are read (and clears the deadline then, so an earlier one does no harm),
// and a deadline set after that fails the background read, which cancels the request's context and with it the
// vendor call. fire and finish therefore share a lock: a cut that has not set the deadline when finish runs never
// does, and finish reports one that has, so its call is refused.
type bodyReadCut struct {
	deadline func(time.Time) error
	stop     func() bool
	mu       sync.Mutex
	done     bool
	cut      bool
}

func cutBodyReadOn(ctx context.Context, deadline func(time.Time) error) *bodyReadCut {
	c := &bodyReadCut{deadline: deadline}
	c.stop = context.AfterFunc(ctx, c.fire)
	return c
}

func (c *bodyReadCut) fire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done {
		c.cut = true
		_ = c.deadline(time.Now())
	}
}

// finish ends the watch once the read has returned; true when the read deadline was set.
func (c *bodyReadCut) finish() bool {
	c.stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
	return c.cut
}

// stackCredential is S15's credential_sha256 of a relay call: SHA-256 of the exact value of its one auth
// header (`x-api-key` or `authorization` on /anthropic, `authorization` on /openai and /chatgpt). On /chatgpt
// the hashed text is that value, a line feed, and the `chatgpt-account-id` value (a header value never holds a
// line feed, so the join is unambiguous). A Codex call without the account id gets the one its token's claim
// names (v1.7 item 9, codexClaimAccountID), set on h, so it is hashed, checked and sent to the vendor exactly as
// one the relay sent; a call that sends one keeps it. ok is false for no auth header, two of them, a repeated
// one, or a Codex call without exactly one account id after that: a second credential could reach the vendor
// unchecked.
func stackCredential(rt route, h http.Header) (string, bool) {
	authorization, apiKey := h.Values("Authorization"), h.Values("X-Api-Key")
	var value string
	switch {
	case len(authorization) == 1 && len(apiKey) == 0:
		value = authorization[0]
	case len(apiKey) == 1 && len(authorization) == 0 && rt.name == "/anthropic":
		value = apiKey[0]
	default:
		return "", false
	}
	if rt.name == "/chatgpt" {
		accountID := h.Values("Chatgpt-Account-Id")
		if len(accountID) == 0 {
			if id, ok := codexClaimAccountID(value); ok {
				h.Set("Chatgpt-Account-Id", id)
				accountID = []string{id}
			}
		}
		if len(accountID) != 1 {
			return "", false
		}
		value += "\n" + accountID[0]
	}
	return sha256Hex([]byte(value)), true
}

// codexTokenMax is relay-connector's MAX_CREDENTIAL_LENGTH: a longer token is in no account table, so its
// claims are not read.
const codexTokenMax = 8192

// codexClaimAccountID is the `https://api.openai.com/auth`.`chatgpt_account_id` claim of a Codex
// authorization value, `Bearer <JWT>` (v1.7 item 9). Only the payload is read and the signature is not checked:
// the value is then hashed with the id and must match the account table, whose digest the entry computed from
// the same claim (relay-connector chatgptTokenClaims). ok is false for another form, a payload that is not
// base64url JSON, no claim, or a claim off relay-connector's account id format (1-128 of A-Z a-z 0-9 _ -),
// which also keeps it a valid header value.
func codexClaimAccountID(authorization string) (string, bool) {
	token, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok || len(token) > codexTokenMax {
		return "", false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims, auth map[string]json.RawMessage
	var id string
	if json.Unmarshal(payload, &claims) != nil || json.Unmarshal(claims["https://api.openai.com/auth"], &auth) != nil ||
		json.Unmarshal(auth["chatgpt_account_id"], &id) != nil || !codexAccountIDFormat(id) {
		return "", false
	}
	return id, true
}

func codexAccountIDFormat(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func sha256Hex(p []byte) string {
	sum := sha256.Sum256(p)
	return hex.EncodeToString(sum[:])
}

// headersSHA256 commits to the header set sent to the vendor (the attempt record's headers_sha256): one
// "name:value\n" line per value, names in lower case and sorted, values in the order received.
func headersSHA256(h http.Header) string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
		if li != lj {
			return li < lj
		}
		return names[i] < names[j]
	})
	var text strings.Builder
	for _, name := range names {
		for _, value := range h[name] {
			text.WriteString(strings.ToLower(name))
			text.WriteByte(':')
			text.WriteString(value)
			text.WriteByte('\n')
		}
	}
	return sha256Hex([]byte(text.String()))
}

// stackResponseHeaders are the vendor response headers a `response` record carries (S17, S24: the entry
// passes only these besides its own): the media type and coding of the body, and the vendors' retry hints.
var stackResponseHeaders = []string{"Content-Type", "Content-Encoding", "Retry-After", "Retry-After-Ms"}

func allowlistedHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, name := range stackResponseHeaders {
		if values := h.Values(name); len(values) > 0 {
			out[strings.ToLower(name)] = strings.Join(values, ", ")
		}
	}
	return out
}

// attemptObserver turns one accepted call's vendor answer into its S17 records; the bytes themselves go to
// the relay unchanged (S20). Its methods run on the call's own goroutine, in forward's order. A coded answer is
// decoded for what egress reads (stack_coding.go); one in a coding egress does not decode is cut (response_read).
type attemptObserver struct {
	stack   *stack
	req     *stackRequest
	attempt *stackAttempt
	account stackAccount
	// credHash is the call's credential_sha256 (S40's credential-change clear).
	credHash string
	// route is the call's vendor route: how an untyped answer reads depends on it (streamAnswer).
	route route
	// relay is the relay's request context: done when the relay closed its connection.
	relay context.Context
	// committed is this attempt's verified S18 result, handed to req.releaseReceived on a 2xx response head.
	committed *stackCommittedCheck
	// dispatchedAt is when egress began dispatching this upstream attempt (collapses concurrent 401 bursts).
	dispatchedAt time.Time
	// large is whether the call is one the silent watch counts (stack_silent.go); said logs what the watch has to say.
	large bool
	said  func(*silentLine)

	status int
	// digester is set for an SSE answer, whole for any other answer: egress digests what the vendor's bytes say,
	// decoded when the vendor coded them (decoder).
	digester stackEventDigester
	whole    bool
	// decoder undoes the answer's content codings (nil for an uncoded answer); contentBytes counts the bytes the
	// records read: the answer's own bytes, after decoding.
	decoder      *stackDecoder
	contentBytes int64
	// stopped is why the observer stopped the answer when that is not the budget (egress_limit): response_read
	// for a coding egress does not decode or a coded stream that does not decode.
	stopped string
	// held is the body while a record may still need it: whole up to -stack-max-answer-bytes for its
	// digest, an error body up to 64 KiB, both decoded. keep is that bound (0: nothing is held); past it held is
	// dropped.
	held []byte
	keep int64
	seq  int
	// hold is the attempt's share of the budget (S17): the vendor's response headers, held's capacity, the
	// digester's buffers (digesterHeld) and the decoder's state (stackDecodeSink.charge), until the attempt ends.
	hold         stackHold
	digesterHeld int64
	// pending is an error answer while it is held (S35), observed is set once the answer was classified and the
	// rules ran, full when a cooling entry it called for did not fit (S38).
	pending  []byte
	observed bool
	full     bool
}

func (o *attemptObserver) gotConn(reused bool) { o.attempt.connReused.Store(&reused) }

func (o *attemptObserver) holds(status int) bool { return status >= http.StatusBadRequest }

func (o *attemptObserver) holdChunk(p []byte) bool {
	var ok bool
	if o.pending, ok = growHeld(o.pending, len(p), stackErrorBodyMax+forwardBufferBytes, &o.hold); !ok {
		return false
	}
	o.pending = append(o.pending, p...)
	return true
}

func (o *attemptObserver) afterHold(wait time.Duration, fire func()) *time.Timer {
	return o.stack.afterFunc(wait, fire)
}

// release is S35's step after the hold: classify, apply the rules, then the `response` record. The held bytes'
// share of the budget stays with the attempt until it ends; the answer's own records hold their copy beside it.
func (o *attemptObserver) release(status int, header http.Header, complete bool) ([]byte, bool) {
	held := o.pending
	o.pending = nil
	body, readable := o.errorText(header, held, complete)
	o.observe(status, header, body, readable)
	if !o.response(status, header) {
		return nil, false
	}
	return held, true
}

// errorText is what S35 reads of a held error answer: the held bytes, decoded when the vendor coded them (at most
// what the hold keeps, stackErrorBodyMax and one read), and whether that is the whole body. A coding egress does not
// decode, or held bytes that do not decode, leave the status and headers alone to classify.
func (o *attemptObserver) errorText(header http.Header, held []byte, complete bool) ([]byte, bool) {
	codings, known := stackResponseCodings(header)
	if !known {
		return nil, false
	}
	if len(codings) == 0 {
		return held, complete
	}
	reader := &heldDecode{hold: stackHold{budget: o.hold.budget}, limit: stackErrorBodyMax + forwardBufferBytes}
	defer reader.hold.free()
	decoder, err := newStackDecoder(codings, reader)
	if err != nil {
		return nil, false
	}
	defer decoder.close()
	if err := decoder.write(held); err != nil {
		// Past the hold's bound (S35 reads no partial body) or not decodable.
		return reader.text, false
	}
	if complete {
		complete = decoder.end() == nil
	}
	return reader.text, complete && !reader.over
}

// heldDecode is errorText's sink: the decoded text up to limit, under its own share of the budget.
type heldDecode struct {
	hold  stackHold
	limit int
	text  []byte
	over  bool
}

func (h *heldDecode) charge(n int64) bool { return h.hold.grow(n) }

func (h *heldDecode) decoded(p []byte) bool {
	if len(h.text)+len(p) > h.limit {
		h.over = true
		return false
	}
	var ok bool
	if h.text, ok = growHeld(h.text, len(p), int64(h.limit), &h.hold); !ok {
		return false
	}
	h.text = append(h.text, p...)
	return true
}

// observe reads the vendor answer once (S35, S36), gives it to the health and the rules (S38), and keeps its
// reading for the attempt's `end` record.
func (o *attemptObserver) observe(status int, header http.Header, body []byte, complete bool) {
	o.observed = true
	observation := newObservation(o.account, o.credHash, o.req.model, o.route.name, status, header, body, complete, o.stack.now())
	observation.countTokens = o.req.countTokens
	observation.dispatchedAt = o.dispatchedAt
	o.full = o.stack.health.observe(observation)
	o.req.answered(o.attempt, status, observation.answer.vendorCode, observation.answer.class)
	if o.large {
		o.said(o.stack.silent.answered(o.account.id, o.account.vendor, status >= http.StatusOK && status < http.StatusMultipleChoices, o.dispatchedAt, o.stack.now()))
	}
}

// failed is a call that got no response. D72's pre-connect codes mean the vendor was never reached, which is
// what a `refused` record says; only egress_upstream_failed failed on an open vendor connection. Both read as the
// account's or its proxy's failure (S46), so a call cancelled before the answer head by an end that is neither's
// says so instead, wherever the call was (the dial, the proxy's tunnel, the vendor's answer): the rid's end (whose
// own `end` this one follows and is dropped with), the KMS lease's (Gray's own: timeout, class gray_ended), or the
// relay going away (relay_closed). egress_internal is Gray's own whatever else ended.
func (o *attemptObserver) failed(code string) {
	n := o.attempt.n
	o.committed = nil
	o.hold.free()
	if reason := o.cancelledBy(); reason != "" && code != errInternal {
		if o.large && !o.stack.leaseEnded() {
			o.said(o.stack.silent.wentSilent(o.account.id, o.account.vendor, o.dispatchedAt, o.stack.now()))
		}
		o.req.finish(n, nil, reason, false)
		return
	}
	if code == errUpstreamFailed {
		// Nothing answered on an open connection through the account's proxy: rest that account and drop its idle
		// connections before the end record goes out, so the relay's next call and the lane's look at the accounts
		// (POST /v1/stack/pacing/status) already see it.
		if o.account.spec != nil {
			o.stack.health.proxyReset(o.account, o.credHash, o.attempt.connReused.Load())
			if o.stack.dropIdle != nil {
				o.stack.dropIdle(o.account.id)
			}
		}
		o.req.finish(n, nil, endVendorReset, false)
		return
	}
	class := stackRefusalClass(code, o.account.spec != nil)
	if class == classProxy {
		// Before the record goes out, so the relay's next call already meets the rest.
		o.stack.health.proxyFailed(o.account, o.dispatchedAt)
	}
	o.req.finishRefused(n, feedRefused{T: "refused", N: n, AccountID: &o.account.id, ProxyID: o.account.proxyID, Code: code, Class: class})
}

// cancelledBy is the `end` reason of an end that cancels the vendor call and is not the vendor's, the account's or
// the proxy's, in the order attemptEndReason reads them; "" when none happened.
func (o *attemptObserver) cancelledBy() string {
	switch {
	case o.req.ctx.Err() != nil, o.stack.leaseEnded():
		return endTimeout
	case o.relay.Err() != nil:
		return endRelayClosed
	}
	return ""
}

// response takes the vendor's header block into the hold, decides how the answer is read, and queues the
// `response` record; false when the budget holds neither.
func (o *attemptObserver) response(status int, header http.Header) bool {
	if !o.observed {
		o.observe(status, header, nil, false)
	}
	o.status = status
	if status >= http.StatusOK && status < http.StatusMultipleChoices {
		o.req.releaseReceived(o.committed)
		o.committed = nil
	}
	if !o.hold.grow(headerBytes(header)) {
		return false
	}
	stream := streamAnswer(o.route, status, header)
	streamRefused := o.req.countTokens && stream
	codings, known := stackResponseCodings(header)
	if known && !streamRefused {
		if stream {
			o.digester = o.stack.newDigester()
		} else {
			o.whole = true
			o.keep = o.stack.maxAnswerBytes
		}
		if status >= http.StatusBadRequest && o.keep < stackErrorBodyMax {
			o.keep = stackErrorBodyMax
		}
	}
	if !o.req.record(feedResponse{T: "response", N: o.attempt.n, Status: status, Stream: stream, Headers: allowlistedHeaders(header)}) {
		return false
	}
	if streamRefused || !known {
		// Nothing of it could be digested: an SSE reply on count_tokens, or a coding the relay did not offer
		// egress to decode (stack_coding.go only forwards codings egress decodes).
		o.stopped = errResponseRead
		return false
	}
	if len(codings) > 0 {
		decoder, err := newStackDecoderForStream(codings, o, stream)
		if err != nil {
			o.decodeFailed(err)
			return false
		}
		o.decoder = decoder
	}
	return true
}

// stopCode is why the observer stopped the answer: response_read, or "" for the budget (egress_limit). An answer
// stopped because its rid ended is response_read, as one whose vendor read that end cancelled first.
func (o *attemptObserver) stopCode() string {
	if o.stopped == "" && o.req.ended() {
		return errResponseRead
	}
	return o.stopped
}

// decodeFailed notes why the decoder stopped: the budget or the ratio bound said so already (egress_limit);
// anything else is a coded stream egress could not read.
func (o *attemptObserver) decodeFailed(err error) {
	if !errors.Is(err, errDecodeStopped) {
		o.stopped = errResponseRead
	}
}

// chunk holds what the records still need of p and digests it, all under the budget, before p goes to the
// relay; false stops the answer (S17 egress_limit, or response_read for a coded stream that does not decode).
// A coded chunk goes through the decoder, which hands what it says to decoded.
func (o *attemptObserver) chunk(p []byte) bool {
	o.attempt.bytes.Add(int64(len(p)))
	if o.decoder == nil {
		return o.content(p)
	}
	if err := o.decoder.write(p); err != nil {
		o.decodeFailed(err)
		return false
	}
	return true
}

// charge is the decoder's state in the attempt's hold (stackDecodeSink).
func (o *attemptObserver) charge(n int64) bool { return o.hold.grow(n) }

// decoded takes one decoded piece (stackDecodeSink), within stackDecodeRatioMax of the vendor bytes read.
func (o *attemptObserver) decoded(p []byte) bool {
	if o.contentBytes+int64(len(p)) > stackDecodeRatioMax*o.attempt.bytes.Load()+stackDecodeSlackBytes {
		return false
	}
	return o.content(p)
}

// content is p of what the answer says, the vendor's bytes or their decoding: held while a record needs it, and
// digested.
func (o *attemptObserver) content(p []byte) bool {
	o.contentBytes += int64(len(p))
	total := o.contentBytes
	if o.keep > 0 {
		if total > o.keep {
			// No record can use the body any more (it outgrew the body digest's and the error body's bounds).
			o.hold.shrink(int64(cap(o.held)))
			o.held, o.keep = nil, 0
		} else {
			var ok bool
			if o.held, ok = growHeld(o.held, len(p), o.keep, &o.hold); !ok {
				return false
			}
			o.held = append(o.held, p...)
		}
	}
	if o.digester == nil {
		return true
	}
	digests := o.digester.Write(p)
	// The digester's buffers hold the event in progress (a single long `data` line among them) and keep their
	// capacity; the hold follows them.
	held := int64(o.digester.Held())
	if held < o.digesterHeld {
		o.hold.shrink(o.digesterHeld - held)
	} else if !o.hold.grow(held - o.digesterHeld) {
		return false
	}
	o.digesterHeld = held
	return o.req.record(o.events(digests)...)
}

func (o *attemptObserver) events(digests []string) []any {
	records := make([]any, 0, len(digests))
	for _, digest := range digests {
		records = append(records, feedEvent{T: "event", N: o.attempt.n, Seq: o.seq, Digest: digest})
		o.seq++
	}
	return records
}

// finished writes the trailing records and `end` together. Only a clean EOF has a final event, a body
// digest or an error body: after a break the relay has a cut answer, and nothing about it is released. A coded
// answer's EOF first takes the decoder's last output; a coded stream that does not end cleanly there (cut inside
// its coding, or bytes after its end) ends as a vendor read that failed.
func (o *attemptObserver) finished(code string) {
	n := o.attempt.n
	if o.decoder != nil {
		if code == "" {
			if err := o.decoder.end(); err != nil {
				o.decodeFailed(err)
				code = cmp.Or(o.stopped, errEgressLimit)
			}
		}
		o.decoder.close()
		o.decoder = nil
	}
	total := o.contentBytes
	var records []any
	reason := endEOF
	// S34 stream_error: read before Close, which resets the digester.
	streamFailed := false
	if failing, ok := o.digester.(interface{ streamFailed() bool }); ok {
		streamFailed = failing.streamFailed()
	}
	switch {
	case code == "":
		if o.digester != nil {
			records = o.events(o.digester.Close())
		}
		if o.whole && total <= o.stack.maxAnswerBytes {
			records = append(records, feedBody{T: "body", N: n, Digest: o.stack.bodyDigest(o.held), Bytes: total})
		}
		if o.status >= http.StatusBadRequest && total <= stackErrorBodyMax {
			records = append(records, feedErrorBody{T: "error_body", N: n, B64: base64.StdEncoding.EncodeToString(o.held)})
		}
	default:
		reason = attemptEndReason(code, o.req.ctx.Err() != nil, o.stopped != "", o.stack.leaseEnded(), o.relay.Err() != nil)
	}
	// The held answer and the digester go now; the trailing records take their own bytes, and an `end` with
	// egress_limit replaces them when the budget cannot hold them.
	o.held, o.digester, o.pending, o.committed = nil, nil, nil, nil
	o.hold.free()
	o.req.finish(n, records, reason, streamFailed)
}

// attemptEndReason is the `end` reason of an attempt that did not end at a clean EOF, by code (forward's, or
// response_read for a coded answer that did not decode), whether the rid had ended, whether the observer stopped the
// answer for its coding, whether the KMS lease had ended, and whether the relay had closed its connection. The
// lease's end cancels the call as the rid's does and is Gray's own, not a vendor reset of the account: timeout, class
// gray_ended.
//
// A coding failure is the vendor's whatever the relay did after: an answer cut inside its coding still reaches the
// relay whole by its own framing, and the relay may close before the decoder's end is read. Checking the relay first
// made that end relay_closed or vendor_reset by which came first (TestStackUndecodableAnswers, "gzip cut at its end",
// failed once in CI on 2026-11-17).
func attemptEndReason(code string, ridEnded, codingFailed, leaseEnded, relayClosed bool) string {
	switch {
	case code == errEgressLimit:
		return endEgressLimit
	case code == errClientWrite:
		return endRelayClosed
	case ridEnded:
		// The rid ended, and its end already wrote this attempt's `end` (timeout or entry_closed); this one
		// is dropped with the closed feed.
		return endTimeout
	case codingFailed:
		return endVendorReset
	case leaseEnded:
		return endTimeout
	case relayClosed:
		return endRelayClosed
	default:
		return endVendorReset
	}
}

func eventStream(h http.Header) bool {
	mediaType, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && mediaType == "text/event-stream"
}

// streamAnswer is eventStream with D126's Codex rule, the lane's `chatgptStreamTyped`
// (workers/gateway/src/lane/deps.ts) mirrored: ChatGPT's Codex backend answers a streamed `/responses`
// request with an SSE body and no content-type header at all (measured 2026-10-22), so on /chatgpt a 2xx
// answer that has a body and names no type is read as text/event-stream. "Has a body" is the Fetch rule
// the lane's `response.body !== null` follows: 204 and 205 have none. An answer that names any type (even
// an empty one), an error, and every other route's answer are read by their own type.
func streamAnswer(rt route, status int, h http.Header) bool {
	if rt.name == "/chatgpt" && status >= 200 && status <= 299 && status != http.StatusNoContent && status != http.StatusResetContent {
		if _, typed := h["Content-Type"]; !typed {
			return true
		}
	}
	return eventStream(h)
}

// stackAcceptance is the S18 check's answer (stack_seam.go): the relay's member edits as
// request.modified ops, its appends as RelayAppends, its own changes when it made any (stack_changes.go),
// and the SHA-256 of the forwarded body's JCS form. The `attempt` record carries the arrays as `ops` and
// `appended`, the changes with the call's header changes as `changed`, and the digest as `body_jcs_sha256`.
type stackAcceptance struct {
	Ops                json.RawMessage `json:"ops"`
	Appended           json.RawMessage `json:"appended"`
	Changed            *stackChanged   `json:"changed"`
	ForwardedJCSSHA256 string          `json:"forwarded_jcs_sha256"`
}

// parseStackAcceptance accepts exactly one object with the three members: two JSON arrays and a
// lower-hex SHA-256.
func parseStackAcceptance(answer json.RawMessage) (stackAcceptance, bool) {
	dec := json.NewDecoder(bytes.NewReader(answer))
	dec.DisallowUnknownFields()
	var accepted stackAcceptance
	if err := dec.Decode(&accepted); err != nil {
		return stackAcceptance{}, false
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return stackAcceptance{}, false
	}
	for _, list := range []json.RawMessage{accepted.Ops, accepted.Appended} {
		if len(list) == 0 || list[0] != '[' {
			return stackAcceptance{}, false
		}
	}
	if len(accepted.ForwardedJCSSHA256) != 2*sha256.Size || !isLowerHex(accepted.ForwardedJCSSHA256) {
		return stackAcceptance{}, false
	}
	if changed := accepted.Changed; changed != nil && (changed.Body == nil || (len(changed.Body) == 0 && changed.Omitted == 0) ||
		(changed.Values != stackValuesIncluded && changed.Values != stackValuesOmitted)) {
		return stackAcceptance{}, false
	}
	return accepted, true
}
