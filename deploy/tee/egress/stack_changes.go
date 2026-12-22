package main

// Relay changes (docs/relay-request-changes.md, owner 2026-11-02). What the relay's software does with a request is
// the relay's business: a forwarded body may differ from the customer's anywhere except the members that keep a
// customer protection (the kept limits below), and a call's headers carry the relay's own values except the names
// that would add a credential or switch the account (P6) or that egress itself must write (P5). Egress does not refuse such a difference; it
// describes it, and the description goes into the `attempt` record as `changed` and from there into the receipt
// (`relay_stack.changed`). It does so only for a rid whose RewriteSpec says `relay_changes: true`, which the entry
// sets when it writes that event: no change is ever accepted that the receipt would not describe. Without it (a
// customer who chose relays that change nothing) the body is checked against the spec alone and the vendor gets
// Gray's own header set (S32, S32a).
//
// The kept limits of the body, each a refusal at its path:
//
//   - P3 model: `/model` is the route's upstream model (the RewriteSpec's model rule), and `/models` is only
//     removed, so no fallback list reaches the vendor;
//   - P4 billing and P5 the answer's form: `/stream` is the customer's (or the spec's set value on Codex), so the
//     lane reads the answer, and its usage, in the form the customer asked for; the spec's required values (Chat
//     `/stream_options/include_usage`, Codex `/store`, `/stream`) hold;
//   - P2 no vendor-side retention the relay could read back with its own credential: Chat and Responses `/store`,
//     Responses `/background` and `/conversation`, Messages `/container`, and no added or edited tool of a type
//     whose files the vendor keeps (Messages `code_execution_*`, Responses `code_interpreter`);
//   - P1 destination: no added or edited vendor-side tool that makes the vendor fetch or call an address the relay
//     chooses (Messages `/mcp_servers` and `web_fetch_*` tools, Responses `mcp` and `web_search*` tools, Chat
//     `/web_search_options`), and no added or changed address of media the vendor fetches, anywhere in the body
//     (stack_remote_media.go).
//
// The kept members must be equal to the customer's under the comparison form (stack_json.go): present with the
// same value, or absent on both sides. A null is also equal to an absent member where the absent member leaves the
// capability off (stackUnsetEqual): software that re-serializes a body drops or writes such nulls, and the difference
// is recorded as any other change. Kept tools may be removed, never added or changed: every forwarded tool of
// a kept type is one of the customer's (each used once). Two narrow exceptions apply on OpenAI Responses under
// `relay_changes: true`, both still recorded in `relay_stack.changed`:
//   - a customer's `web_search_preview` or `web_search_preview_2025_03_11` tool may be forwarded with `type`
//     rewritten to `web_search` if and only if every other member of that tool object is identical under
//     sameStackJSON;
//   - when the customer's own received `input` array contains at least one object item with
//     `type: "web_search_call"` and the customer's `tools` array contains no `web_search*` tool, a forwarded
//     request may add at most one `{"type":"web_search"}` or `{"type":"web_search","external_web_access":false}`
//     entry (with no other members).

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"hash"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// stackKeptMembers are the top-level members of each protocol that keep a customer protection besides model,
// models and stream, which every protocol keeps (stackChecker.keeps).
var stackKeptMembers = map[string]map[string]bool{
	protocolAnthropicMessages: setOf("container", "mcp_servers"),
	protocolOpenAIChat:        setOf("store", "web_search_options"),
	protocolOpenAIResponses:   setOf("store", "background", "conversation"),
}

// stackKeptToolTypes are the `/tools` entry types (by prefix; the vendors version them) a relay may remove but not
// add or change.
var stackKeptToolTypes = map[string][]string{
	protocolAnthropicMessages: {"code_execution_", "web_fetch_"},
	protocolOpenAIResponses:   {"code_interpreter", "mcp", "web_search"},
}

const (
	// Closed URL-bearing kept-tool classes emitted on `feedRefused.ToolClass` when a `/tools`
	// `stack_rewrite_refused` refusal involves adding or modifying a tool that can send customer data
	// to a relay-chosen URL or domain (docs/design/relay-ejection.md §1a).
	stackRefusedToolClassMCP      = "mcp"
	stackRefusedToolClassWebFetch = "web_fetch"
)

const (
	// stackChangedMaxBytes bounds one attempt's `changed` JSON, and so its receipt event. A request makes at most
	// RETRY_MAX_ATTEMPTS (5, @gray/config) attempts, so the changes of a whole receipt stay within 40 KiB of the
	// peer hop's 64 KiB `end` frame (PEER_FRAME_MAX_BYTES), beside the receipt's other events.
	stackChangedMaxBytes = 8 << 10
	// stackChangeKeepMax bounds the entries the check keeps for one request; the rest only count. 8 KiB holds
	// far fewer, so this bounds memory, not the receipt.
	stackChangeKeepMax = 256
)

// stackChange is one difference: a body change at an RFC 6901 path (RFC 6902's add, remove and replace), or a
// header change by lower-case name. The byte counts are the UTF-8 lengths of the removed and added values' JCS
// texts (a header's value as sent). While the budget holds them and none is private (stackPrivateMembers,
// stackPublicHeaders), an add or replace carries the added value: a body
// entry as `value_jcs`, a string holding the value's comparison form (stack_json.go; a receipt is an ACI JCS
// document, whose numbers are integers, so a relay's 0.7 travels as text), a header entry as `value`.
type stackChange struct {
	Op           string `json:"op"`
	Path         string `json:"path,omitempty"`
	Name         string `json:"name,omitempty"`
	RemovedBytes int    `json:"removed_bytes"`
	AddedBytes   int    `json:"added_bytes"`
	ValueJCS     string `json:"value_jcs,omitempty"`
	Value        string `json:"value,omitempty"`
}

// valued is whether an add or replace carries its value.
func (c stackChange) valued() bool { return c.ValueJCS != "" || c.Value != "" }

// stackChanged is the `changed` of an attempt record (and of the S18 answer, where headers is empty): the body
// changes as a patch that, applied after the attempt's ops and appends to the customer's body, gives the forwarded
// body; the header changes against Gray's own header set; the body's byte totals, including omitted entries; the
// count of entries left out; and whether every add and replace carries its value.
type stackChanged struct {
	Body         []stackChange `json:"body"`
	Headers      []stackChange `json:"headers"`
	AddedBytes   int64         `json:"added_bytes"`
	RemovedBytes int64         `json:"removed_bytes"`
	Omitted      int           `json:"omitted"`
	Values       string        `json:"values"`
}

const (
	stackValuesIncluded = "included"
	stackValuesOmitted  = "omitted"

	// Domain tags for canonical streaming SHA-256 commitments over full pre-truncation relay changes.
	stackBodyChangesHashDomain   = "gray-relay-stack-body-changes/v1\x00"
	stackHeaderChangesHashDomain = "gray-relay-stack-header-changes/v1\x00"
	stackChangesHashDomain       = "gray-relay-stack-changes/v1\x00"
)

// stackBodyChangesMeta holds O(1)-memory streaming overflow accounting and digest from stackChecker
// over every body change before any cap truncation.
type stackBodyChangesMeta struct {
	totalBodyChanges        int
	omittedBodyAddedBytes   int64
	omittedBodyRemovedBytes int64
	bodyChangesSum          [sha256.Size]byte
}

// stackChangesOverflow is emitted alongside `changed` on an attempt record (and as `relay_stack.changes_overflow`
// in the inner stack receipt) whenever `changed` omits values or drops entries past stackChangedMaxBytes.
type stackChangesOverflow struct {
	ValuesOmitted             bool   `json:"values_omitted"`
	TotalBodyChanges          int    `json:"total_body_changes"`
	TotalHeaderChanges        int    `json:"total_header_changes"`
	OmittedBodyChanges        int    `json:"omitted_body_changes"`
	OmittedHeaderChanges      int    `json:"omitted_header_changes"`
	OmittedBodyAddedBytes     int64  `json:"omitted_body_added_bytes"`
	OmittedBodyRemovedBytes   int64  `json:"omitted_body_removed_bytes"`
	OmittedHeaderAddedBytes   int64  `json:"omitted_header_added_bytes"`
	OmittedHeaderRemovedBytes int64  `json:"omitted_header_removed_bytes"`
	TotalHeaderAddedBytes     int64  `json:"total_header_added_bytes"`
	TotalHeaderRemovedBytes   int64  `json:"total_header_removed_bytes"`
	ChangesSHA256             string `json:"changes_sha256"`
	BodyChangesSHA256         string `json:"body_changes_sha256"`
	HeaderChangesSHA256       string `json:"header_changes_sha256"`
	BodyJCSSHA256             string `json:"body_jcs_sha256"`
}

// Private values. A change to one is recorded with its op, its path or name and its byte counts, and without the value:
// the attempt's `changed` says `values: omitted` and carries `changes_overflow`, whose digests hash stackPrivateValue in
// the value's place.
//
// stackPrivateMembers are the top-level body members whose values are private, on every protocol and at any depth. A
// change under one is recorded at the member itself (diff).
var stackPrivateMembers = setOf("client_metadata", "container", "conversation", "metadata", "prompt", "prompt_cache_key",
	"safety_identifier", "user")

// stackPublicHeaders are the headers whose values are recorded. Every other header's value is private. A relay may send
// any name, so the list is of the public ones.
var stackPublicHeaders = setOf("accept", "accept-encoding", "anthropic-beta", "anthropic-dangerous-direct-browser-access",
	"anthropic-version", "openai-beta", "x-app")

// stackBillingBlock opens the line Claude Code puts in `system` for billing; it can carry a request checksum (`cch`) and a
// prompt id (`cc_prompt_id`). A changed value that holds the block is private wherever it is. Its digest covers the value
// with only those two ids replaced (stackHashedText), so the block takes no other text out of the digest.
var stackBillingBlock = regexp.MustCompile(`(?i)x-anthropic-billing-header`)

var stackBillingIDs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bcch=([0-9a-f-]{1,64})(?:[; ]|$)`),
	regexp.MustCompile(`(?i)\bcc_prompt_id=([0-9a-f-]{1,64})(?:[; ]|$)`),
}

// stackPrivateValue stands for a private value in the change digests. No header or JSON text holds its NUL.
const stackPrivateValue = "gray-relay-stack-private-value/v1\x00"

// stackHashedText is a value's text as the change commitment covers it: in its first billing block, up to the end of that
// line, the first `cch` and the first `cc_prompt_id` are replaced. Everything else is covered as sent, another such token
// or a second block included, so what a relay can leave uncovered is 64 hex digits for each id. The text is JSON, where a
// line or the string ends at a backslash or a quote.
func stackHashedText(text string) string {
	at := stackBillingBlock.FindStringIndex(text)
	if at == nil {
		return text
	}
	end := len(text)
	if n := strings.IndexAny(text[at[1]:], "\\\""); n >= 0 {
		end = at[1] + n
	}
	block := text[at[1]:end]
	for _, id := range stackBillingIDs {
		if found := id.FindStringSubmatchIndex(block); found != nil {
			block = block[:found[2]] + stackPrivateValue + block[found[3]:]
		}
	}
	return text[:at[1]] + block + text[end:]
}

// stackPrivatePath is whether a body change at path (an RFC 6901 pointer) is in one of stackPrivateMembers.
func stackPrivatePath(path string) bool {
	member, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	return stackPrivateMembers[member]
}

func writeHashLenPrefixed(h hash.Hash, s string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func emptyStackBodyChangesSum() [sha256.Size]byte {
	return sha256.Sum256([]byte(stackBodyChangesHashDomain))
}

func hashStackBodyChangesFallback(entries []stackChange) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(stackBodyChangesHashDomain))
	for _, entry := range entries {
		writeHashLenPrefixed(h, entry.Op)
		writeHashLenPrefixed(h, entry.Path)
		writeHashLenPrefixed(h, "")
		writeHashLenPrefixed(h, entry.ValueJCS)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func hashStackHeaderChangesSum(headers []stackChange, base, sent, relay http.Header) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(stackHeaderChangesHashDomain))
	for _, entry := range headers {
		beforeVal := ""
		addedVal := entry.Value
		if entry.Name == "accept-encoding" {
			if relay != nil {
				beforeVal = joinValues("", relay.Values("Accept-Encoding"))
			}
			if sent != nil {
				addedVal = joinValues("", sent.Values("Accept-Encoding"))
			}
		} else {
			if entry.Op != "add" && base != nil {
				beforeVal = joinValues("", base.Values(entry.Name))
			}
			if entry.Op != "remove" && sent != nil {
				addedVal = joinValues("", sent.Values(entry.Name))
			}
		}
		if !stackPublicHeaders[entry.Name] {
			beforeVal, addedVal = stackPrivateValue, stackPrivateValue
		}
		writeHashLenPrefixed(h, entry.Op)
		writeHashLenPrefixed(h, entry.Name)
		writeHashLenPrefixed(h, beforeVal)
		writeHashLenPrefixed(h, addedVal)
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func combineStackChangesSum(bodySum, headerSum [sha256.Size]byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(stackChangesHashDomain))
	_, _ = h.Write(bodySum[:])
	_, _ = h.Write(headerSum[:])
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// keeps is whether the top-level member name keeps a limit, so a difference there stays a refusal. A relay's change to
// cache_control or to a prompt_cache* member is its change, declared like any other: P7 of docs/relay-changes-v2.md
// §2.10 (keeping them as the customer sent them) is part of that parked design (owner, 2026-11-03), and standard v4.3
// lists no such limit.
func (c *stackChecker) keeps(name string) bool {
	if name == "model" || name == "models" || name == "stream" {
		return true
	}
	if rule, ok := c.spec.top[name]; ok && !rule.remove {
		return true
	}
	return stackKeptMembers[c.protocol][name]
}

// stackUnsetEqual is whether one side of a kept member is null and the other absent, for a member whose capability is
// off when it is absent. `store` is not one: an absent Responses `store` stores. Neither is a member the protocol does
// not keep here (`model`, `models`, `stream`).
func stackUnsetEqual(name string, received, forwarded jsontext.Value) bool {
	if name == "store" || (received == nil) == (forwarded == nil) {
		return false
	}
	present := received
	if present == nil {
		present = forwarded
	}
	return present.Kind() == jsontext.KindNull
}

// keptUnset is whether a difference at the protocol's kept member name is null against absent (stackUnsetEqual). A
// member the spec has a rule for is held to its rule.
func (c *stackChecker) keptUnset(name string, received, forwarded jsontext.Value) bool {
	_, ruled := c.spec.top[name]
	return !ruled && stackKeptMembers[c.protocol][name] && stackUnsetEqual(name, received, forwarded)
}

// changed takes a top-level member the declared rules do not cover as the relay's change, or answers the refusal
// path of a kept limit inside it. A member holding the spec's required children (Chat's stream_options) must hold
// them; they are reported as ops, and the rest of the member as changes against the customer's member with them
// applied.
func (c *stackChecker) changed(name, path string, received, forwarded jsontext.Value) string {
	if utf16Length(path) > stackPointerMaxLength {
		// No receipt path names the member; the caller answers the refusal without a path.
		return path
	}
	if children, ok := c.spec.nested[name]; ok {
		baseline, refused := c.requiredChildren(path, children, received, forwarded)
		if refused != "" {
			return refused
		}
		received = baseline
	}
	if name == "tools" {
		if refused := c.keptTools(path, received, forwarded); refused != "" {
			return refused
		}
	}
	if refused := c.addedRemoteMedia(path, forwarded); refused != "" {
		return refused
	}
	c.diff(path, received, forwarded)
	return ""
}

// requiredChildren checks the spec's set children of a two-token rule in the forwarded member and answers the
// customer's member with them applied, recording their ops.
func (c *stackChecker) requiredChildren(path string, children map[string]stackPathRule, received, forwarded jsontext.Value) (jsontext.Value, string) {
	var setNames []string
	for name, rule := range children {
		if !rule.remove {
			setNames = append(setNames, name)
		}
	}
	if len(setNames) == 0 {
		return received, ""
	}
	slices.SortFunc(setNames, compareUTF16)
	forwardedObject, ok := objectOf(forwarded)
	if !ok {
		return nil, path + "/" + pointerToken(setNames[0])
	}
	for _, name := range setNames {
		if value := forwardedObject.members[name]; value == nil || canonicalText(value) != string(children[name].value) {
			return nil, path + "/" + pointerToken(name)
		}
	}
	receivedObject, isObject := objectOf(received)
	switch {
	case received == nil:
		inserted := map[string]jsontext.Value{}
		for _, name := range setNames {
			inserted[name] = children[name].value
		}
		baseline := canonicalObject(setNames, inserted)
		return baseline, c.modify("insert_member", path, baseline)
	case !isObject:
		if canonicalText(received) == "null" {
			inserted := map[string]jsontext.Value{}
			for _, name := range setNames {
				inserted[name] = children[name].value
			}
			baseline := canonicalObject(setNames, inserted)
			return baseline, c.modify("set_member", path, baseline)
		}
		// Another type: the relay's replacement of it is its change.
		return received, ""
	}
	names := slices.Clone(receivedObject.names)
	for _, name := range setNames {
		value, childPath := children[name].value, path+"/"+pointerToken(name)
		current := receivedObject.members[name]
		var refused string
		switch {
		case current == nil:
			names = append(names, name)
			refused = c.modify("insert_member", childPath, value)
		case !sameStackJSON(current, value):
			refused = c.modify("set_member", childPath, value)
		}
		if refused != "" {
			return nil, refused
		}
		receivedObject.members[name] = value
	}
	return canonicalObject(names, receivedObject.members), ""
}

// keptTools answers the path of the first forwarded tool of a kept type that is not one of the customer's tools.
// Exact matches (sameStackJSON) are paired first so a one-way OpenAI Responses alias match
// (`web_search_preview` / `web_search_preview_2025_03_11` -> `web_search` with every other member identical)
// cannot steal a customer tool that another forwarded entry matches verbatim. On OpenAI Responses, when the
// customer's own received `input` array contains a `web_search_call` item and the customer's `tools` array
// contains no `web_search*` entry, at most one `{"type":"web_search"}` or
// `{"type":"web_search","external_web_access":false}` entry (with no other members) is also accepted.
// All unmatched kept tools are scanned for a URL-bearing tool class (`mcp`, `web_fetch`) so putting a non-URL
// mismatch earlier in `/tools` cannot hide a URL-bearing tool edit from 1-strike ejection. On OpenAI Responses,
// if an unmatched `web_search*` tool adds, changes, or strips any `*_domains` member (such as
// `filters.allowed_domains`), `toolsURLSubfields` is left false so the console fails closed to 1-strike ejection.
func (c *stackChecker) keptTools(path string, received, forwarded jsontext.Value) string {
	kinds := stackKeptToolTypes[c.protocol]
	forwardedTools, ok := elementsOf(forwarded)
	if len(kinds) == 0 || !ok {
		return ""
	}
	receivedTools, _ := elementsOf(received)
	used := make([]bool, len(receivedTools))
	matched := make([]bool, len(forwardedTools))
	for index, tool := range forwardedTools {
		if !keptTool(kinds, tool) {
			matched[index] = true
			continue
		}
		for candidate, customer := range receivedTools {
			if !used[candidate] && sameStackJSON(customer, tool) {
				used[candidate], matched[index] = true, true
				break
			}
		}
	}
	firstRefused := -1
	reconcileChecked := false
	reconcileEligible := false
	reconcileUsed := false
	for index, tool := range forwardedTools {
		if matched[index] {
			continue
		}
		if c.protocol == protocolOpenAIResponses {
			for candidate, customer := range receivedTools {
				if !used[candidate] && responsesWebSearchPreviewAlias(customer, tool) {
					used[candidate], matched[index] = true, true
					break
				}
			}
			if !matched[index] && !reconcileUsed && isResponsesHistoryReconcileWebSearchTool(tool) {
				if !reconcileChecked {
					reconcileChecked = true
					reconcileEligible = !responsesToolsHaveWebSearch(receivedTools) && responsesInputHasWebSearchCall(c.receivedInput)
				}
				if reconcileEligible {
					reconcileUsed, matched[index] = true, true
				}
			}
		}
		if !matched[index] {
			if firstRefused < 0 {
				firstRefused = index
			}
			if c.refusedToolClass == "" {
				c.refusedToolClass = keptToolURLClass(c.protocol, tool)
			}
		}
	}
	if firstRefused >= 0 {
		if c.protocol != protocolOpenAIResponses || !responsesWebSearchTouchesDomains(receivedTools, used, forwardedTools, matched) {
			c.toolsURLSubfields = true
		}
		return path + "/" + strconv.Itoa(firstRefused)
	}
	return ""
}

// responsesWebSearchTouchesDomains reports whether an OpenAI Responses `/tools` refusal involves adding,
// changing, or stripping any `*_domains` member (such as `filters.allowed_domains`, `blocked_domains`, or
// `filters.excluded_domains`) on an unmatched `web_search*` tool. All unmatched forwarded `web_search*` tools
// are checked so placing a bare `web_search` ahead of a domain-bearing `web_search` cannot hide the domain
// change. When true, egress omits `tools_url_subfields` so the console fails closed into immediate 1-strike
// ejection for `/tools`.
func responsesWebSearchTouchesDomains(receivedTools []jsontext.Value, used []bool, forwardedTools []jsontext.Value, matched []bool) bool {
	var unmatchedFwd []map[string]jsontext.Value
	for index, tool := range forwardedTools {
		if matched[index] || !keptTool([]string{"web_search"}, tool) {
			continue
		}
		domains := map[string]jsontext.Value{}
		collectDomainMembers("", tool, domains)
		unmatchedFwd = append(unmatchedFwd, domains)
	}
	if len(unmatchedFwd) == 0 {
		return false
	}
	var unmatchedCust []map[string]jsontext.Value
	for candidate, customer := range receivedTools {
		if used[candidate] || !keptTool([]string{"web_search"}, customer) {
			continue
		}
		domains := map[string]jsontext.Value{}
		collectDomainMembers("", customer, domains)
		unmatchedCust = append(unmatchedCust, domains)
	}
	custPaired := make([]bool, len(unmatchedCust))
	for _, fwdDomains := range unmatchedFwd {
		if len(fwdDomains) == 0 {
			continue
		}
		paired := false
		for i, custDomains := range unmatchedCust {
			if !custPaired[i] && sameDomainMembers(custDomains, fwdDomains) {
				custPaired[i], paired = true, true
				break
			}
		}
		if !paired {
			return true
		}
	}
	for i, custDomains := range unmatchedCust {
		if !custPaired[i] && len(custDomains) > 0 {
			return true
		}
	}
	return false
}

// collectDomainMembers recursively records every object member whose key ends with `_domains` at its RFC 6901
// path inside value.
func collectDomainMembers(prefix string, value jsontext.Value, out map[string]jsontext.Value) {
	if obj, ok := objectOf(value); ok {
		for _, name := range obj.names {
			child := obj.members[name]
			childPath := prefix + "/" + pointerToken(name)
			if strings.HasSuffix(name, "_domains") {
				out[childPath] = child
				continue
			}
			collectDomainMembers(childPath, child, out)
		}
		return
	}
	if elems, ok := elementsOf(value); ok {
		for i, elem := range elems {
			collectDomainMembers(prefix+"/"+strconv.Itoa(i), elem, out)
		}
	}
}

func sameDomainMembers(a, b map[string]jsontext.Value) bool {
	if len(a) != len(b) {
		return false
	}
	for path, valA := range a {
		valB, ok := b[path]
		if !ok || !sameStackJSON(valA, valB) {
			return false
		}
	}
	return true
}

// keptToolURLClass returns the closed URL-bearing tool class for an unmatched forwarded kept tool, or "" for
// non-URL kept tools (such as `web_search`, `code_interpreter`, `code_execution_*`, or `retrieval`).
func keptToolURLClass(protocol string, tool jsontext.Value) string {
	object, ok := objectOf(tool)
	if !ok {
		return ""
	}
	kind, ok := stringOf(object.members["type"])
	if !ok {
		return ""
	}
	switch protocol {
	case protocolOpenAIResponses:
		if strings.HasPrefix(kind, "mcp") {
			return stackRefusedToolClassMCP
		}
	case protocolAnthropicMessages:
		if kind == "web_fetch" || strings.HasPrefix(kind, "web_fetch_") {
			return stackRefusedToolClassWebFetch
		}
	}
	return ""
}

// responsesInputHasWebSearchCall reports whether a Responses request's customer `input` array
// contains at least one object item whose `type` string equals `"web_search_call"`.
func responsesInputHasWebSearchCall(input jsontext.Value) bool {
	items, ok := elementsOf(input)
	if !ok {
		return false
	}
	for _, item := range items {
		obj, ok := objectOf(item)
		if !ok {
			continue
		}
		if typ, ok := stringOf(obj.members["type"]); ok && typ == "web_search_call" {
			return true
		}
	}
	return false
}

// responsesToolsHaveWebSearch reports whether tools already contains any `web_search` or `web_search_*` entry.
func responsesToolsHaveWebSearch(tools []jsontext.Value) bool {
	for _, tool := range tools {
		if keptTool([]string{"web_search"}, tool) {
			return true
		}
	}
	return false
}

// isResponsesHistoryReconcileWebSearchTool reports whether tool is strictly one of the two minimal
// OpenAI Responses `web_search` forms accepted when the customer's received `input` array contains a
// `web_search_call` item and `tools` declares no `web_search*` entry: `{"type":"web_search"}` or
// `{"type":"web_search","external_web_access":false}`.
func isResponsesHistoryReconcileWebSearchTool(tool jsontext.Value) bool {
	obj, ok := objectOf(tool)
	if !ok {
		return false
	}
	typ, ok := stringOf(obj.members["type"])
	if !ok || typ != "web_search" {
		return false
	}
	switch len(obj.names) {
	case 1:
		return true
	case 2:
		return obj.names[0] == "external_web_access" &&
			obj.names[1] == "type" &&
			sameStackJSON(obj.members["external_web_access"], jsontext.Value("false"))
	default:
		return false
	}
}

// responsesWebSearchPreviewAlias reports whether forwarded is an OpenAI Responses `web_search` tool whose only
// difference from customer is rewriting `type` from `web_search_preview` or `web_search_preview_2025_03_11` to
// `web_search`, with every other member present on both sides and equal under sameStackJSON.
func responsesWebSearchPreviewAlias(customer, forwarded jsontext.Value) bool {
	customerObj, ok := objectOf(customer)
	if !ok {
		return false
	}
	forwardedObj, ok := objectOf(forwarded)
	if !ok {
		return false
	}
	customerType, ok := stringOf(customerObj.members["type"])
	if !ok || (customerType != "web_search_preview" && customerType != "web_search_preview_2025_03_11") {
		return false
	}
	forwardedType, ok := stringOf(forwardedObj.members["type"])
	if !ok || forwardedType != "web_search" {
		return false
	}
	if len(customerObj.names) != len(forwardedObj.names) {
		return false
	}
	for i, name := range customerObj.names {
		if forwardedObj.names[i] != name {
			return false
		}
		if name == "type" {
			continue
		}
		if !sameStackJSON(customerObj.members[name], forwardedObj.members[name]) {
			return false
		}
	}
	return true
}

func keptTool(kinds []string, tool jsontext.Value) bool {
	object, ok := objectOf(tool)
	if !ok {
		return false
	}
	kind, ok := stringOf(object.members["type"])
	if !ok {
		return false
	}
	for _, prefix := range kinds {
		if strings.HasPrefix(kind, prefix) {
			return true
		}
	}
	return false
}

// diff records the changes that turn received into forwarded at path (nil is absent): objects member by member in
// JCS order, arrays by their common ends and then index by index, anything else as a whole. A path past the
// receipt's bound is not written: the nearest container that fits is replaced as a whole. Neither is a path
// under a private member (stackPrivateMembers): the member is replaced as a whole.
func (c *stackChecker) diff(path string, received, forwarded jsontext.Value) {
	switch {
	case received == nil && forwarded == nil:
		return
	case received == nil:
		c.change("add", path, nil, forwarded)
		return
	case forwarded == nil:
		c.change("remove", path, received, nil)
		return
	case sameStackJSON(received, forwarded):
		return
	case stackPrivatePath(path):
		c.change("replace", path, received, forwarded)
		return
	}
	if left, ok := objectOf(received); ok {
		if right, ok := objectOf(forwarded); ok {
			names := unionNames(left.names, right.names)
			if !slices.ContainsFunc(names, func(name string) bool { return utf16Length(path+"/"+pointerToken(name)) > stackPointerMaxLength }) {
				for _, name := range names {
					c.diff(path+"/"+pointerToken(name), left.members[name], right.members[name])
				}
				return
			}
		}
	}
	if left, ok := elementsOf(received); ok {
		if right, ok := elementsOf(forwarded); ok && utf16Length(path+"/"+strconv.Itoa(max(len(left), len(right)))) <= stackPointerMaxLength {
			c.diffElements(path, left, right)
			return
		}
	}
	c.change("replace", path, received, forwarded)
}

// diffElements skips the arrays' common prefix and suffix, diffs the middle pairwise, then adds the forwarded
// array's extra elements or removes the received array's (from the highest index, so each path names its element).
func (c *stackChecker) diffElements(path string, left, right []jsontext.Value) {
	prefix := 0
	for prefix < len(left) && prefix < len(right) && sameStackJSON(left[prefix], right[prefix]) {
		prefix++
	}
	suffix := 0
	for suffix < len(left)-prefix && suffix < len(right)-prefix && sameStackJSON(left[len(left)-1-suffix], right[len(right)-1-suffix]) {
		suffix++
	}
	middleLeft, middleRight := len(left)-prefix-suffix, len(right)-prefix-suffix
	paired := min(middleLeft, middleRight)
	at := func(index int) string { return path + "/" + strconv.Itoa(prefix+index) }
	for index := 0; index < paired; index++ {
		c.diff(at(index), left[prefix+index], right[prefix+index])
	}
	for index := paired; index < middleRight; index++ {
		c.change("add", at(index), nil, right[prefix+index])
	}
	for index := middleLeft - 1; index >= paired; index-- {
		c.change("remove", at(index), left[prefix+index], nil)
	}
}

// change records one body change; past stackChangeKeepMax entries it only counts, while still streaming
// every change into bodyDiffHash in O(1) memory so overflow digests cover the complete diff.
func (c *stackChecker) change(op, path string, removed, added jsontext.Value) {
	removedText, addedText := canonicalText(removed), canonicalText(added)
	c.removedBytes += int64(len(removedText))
	c.addedBytes += int64(len(addedText))
	c.totalBodyChanges++
	if c.bodyDiffHash == nil {
		c.bodyDiffHash = sha256.New()
		_, _ = c.bodyDiffHash.Write([]byte(stackBodyChangesHashDomain))
	}
	private := stackPrivatePath(path)
	removedHashed, addedHashed := stackHashedText(removedText), stackHashedText(addedText)
	if private {
		removedHashed, addedHashed = stackPrivateValue, stackPrivateValue
	}
	writeHashLenPrefixed(c.bodyDiffHash, op)
	writeHashLenPrefixed(c.bodyDiffHash, path)
	writeHashLenPrefixed(c.bodyDiffHash, removedHashed)
	writeHashLenPrefixed(c.bodyDiffHash, addedHashed)
	if len(c.changes) >= stackChangeKeepMax {
		c.omitted++
		c.omittedBodyAddedBytes += int64(len(addedText))
		c.omittedBodyRemovedBytes += int64(len(removedText))
		return
	}
	entry := stackChange{Op: op, Path: path, RemovedBytes: len(removedText), AddedBytes: len(addedText)}
	if op != "remove" {
		if !private && len(addedText) <= stackChangedMaxBytes && !stackBillingBlock.MatchString(addedText) {
			entry.ValueJCS = addedText
		} else {
			c.valuesOmitted = true
		}
	}
	c.changes = append(c.changes, entry)
}

// bodyChangesMeta returns the streaming body change metadata and SHA-256 commitment, or nil when no body changed.
func (c *stackChecker) bodyChangesMeta() *stackBodyChangesMeta {
	if c.totalBodyChanges == 0 {
		return nil
	}
	var sum [sha256.Size]byte
	copy(sum[:], c.bodyDiffHash.Sum(nil))
	return &stackBodyChangesMeta{
		totalBodyChanges:        c.totalBodyChanges,
		omittedBodyAddedBytes:   c.omittedBodyAddedBytes,
		omittedBodyRemovedBytes: c.omittedBodyRemovedBytes,
		bodyChangesSum:          sum,
	}
}

// bodyChanged is the S18 answer's `changed`, or nil when the relay changed nothing outside the declared rules.
func (c *stackChecker) bodyChanged() *stackChanged {
	if len(c.changes) == 0 && c.omitted == 0 {
		return nil
	}
	values := stackValuesIncluded
	if c.valuesOmitted || c.omitted > 0 {
		values = stackValuesOmitted
	}
	return &stackChanged{Body: c.changes, Headers: []stackChange{}, AddedBytes: c.addedBytes, RemovedBytes: c.removedBytes, Omitted: c.omitted, Values: values}
}

// marshalStackChanged writes changed as JSON without HTML escapes (the receipt keeps the JCS text of values).
func marshalStackChanged(changed stackChanged) []byte {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(changed); err != nil {
		return nil
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

// encodeStackChanged is an attempt record's `changed`: the check's body changes and the call's header changes,
// within stackChangedMaxBytes. Over the bound it drops every value (`values: omitted`), then entries from the end,
// body first, counting them in `omitted`; the byte totals always cover every change. Nil when nothing changed.
func encodeStackChanged(body *stackChanged, headers []stackChange) json.RawMessage {
	changed, _ := encodeStackChangedWithOverflow(body, nil, headers, nil, nil, nil, "")
	return changed
}

// encodeStackChangedWithOverflow builds both the bounded `changed` payload (within stackChangedMaxBytes) and,
// whenever values are omitted or entries are dropped, a fixed-size `changes_overflow` payload containing exact
// per-side counts, omitted byte totals and SHA-256 commitments over all pre-truncation body and header changes.
func encodeStackChangedWithOverflow(body *stackChanged, bodyMeta *stackBodyChangesMeta, headers []stackChange, baseHeader, sentHeader, relayHeader http.Header, forwardedJCSSHA256 string) (json.RawMessage, json.RawMessage) {
	if body == nil && len(headers) == 0 {
		return nil, nil
	}
	out := stackChanged{Body: []stackChange{}, Headers: slices.Clone(headers), Values: stackValuesIncluded}
	if out.Headers == nil {
		out.Headers = []stackChange{}
	}
	if body != nil {
		out.Body = slices.Clone(body.Body)
		out.AddedBytes, out.RemovedBytes, out.Omitted = body.AddedBytes, body.RemovedBytes, body.Omitted
		if body.Values != stackValuesIncluded {
			out.Values = stackValuesOmitted
		}
	}
	for _, list := range [][]stackChange{out.Body, out.Headers} {
		for _, entry := range list {
			if entry.Op != "remove" && !entry.valued() {
				out.Values = stackValuesOmitted
			}
		}
	}
	if out.Values == stackValuesIncluded {
		if text := marshalStackChanged(out); text != nil && len(text) <= stackChangedMaxBytes {
			return text, nil
		}
	}

	var totalHeaderAdded, totalHeaderRemoved int64
	for _, entry := range headers {
		totalHeaderAdded += int64(entry.AddedBytes)
		totalHeaderRemoved += int64(entry.RemovedBytes)
	}
	totalBodyChanges := 0
	omittedBodyChanges := 0
	var omittedBodyAdded, omittedBodyRemoved int64
	if body != nil {
		if bodyMeta != nil {
			totalBodyChanges = bodyMeta.totalBodyChanges
			omittedBodyChanges = body.Omitted
			omittedBodyAdded = bodyMeta.omittedBodyAddedBytes
			omittedBodyRemoved = bodyMeta.omittedBodyRemovedBytes
		} else {
			totalBodyChanges = len(body.Body) + body.Omitted
			omittedBodyChanges = body.Omitted
		}
	}
	totalHeaderChanges := len(headers)
	omittedHeaderChanges := 0
	var omittedHeaderAdded, omittedHeaderRemoved int64

	out.Values = stackValuesOmitted
	for _, list := range [][]stackChange{out.Body, out.Headers} {
		for index := range list {
			list[index].ValueJCS, list[index].Value = "", ""
		}
	}
	text := marshalStackChanged(out)
	for len(text) > stackChangedMaxBytes {
		// Drop entries worth the excess (and room for the count's digits), then measure again.
		excess := len(text) - stackChangedMaxBytes + 8
		for excess > 0 && len(out.Body)+len(out.Headers) > 0 {
			fromBody := len(out.Body) > 0
			list := &out.Body
			if !fromBody {
				list = &out.Headers
			}
			last := (*list)[len(*list)-1]
			entry, _ := json.Marshal(last)
			excess -= len(entry) + 1
			*list = (*list)[:len(*list)-1]
			out.Omitted++
			if fromBody {
				omittedBodyChanges++
				omittedBodyAdded += int64(last.AddedBytes)
				omittedBodyRemoved += int64(last.RemovedBytes)
			} else {
				omittedHeaderChanges++
				omittedHeaderAdded += int64(last.AddedBytes)
				omittedHeaderRemoved += int64(last.RemovedBytes)
			}
		}
		text = marshalStackChanged(out)
	}

	var bodySum [sha256.Size]byte
	switch {
	case bodyMeta != nil:
		bodySum = bodyMeta.bodyChangesSum
	case body == nil:
		bodySum = emptyStackBodyChangesSum()
	default:
		bodySum = hashStackBodyChangesFallback(body.Body)
	}
	headerSum := hashStackHeaderChangesSum(headers, baseHeader, sentHeader, relayHeader)
	combinedSum := combineStackChangesSum(bodySum, headerSum)
	overflowDoc := stackChangesOverflow{
		ValuesOmitted:             true,
		TotalBodyChanges:          totalBodyChanges,
		TotalHeaderChanges:        totalHeaderChanges,
		OmittedBodyChanges:        omittedBodyChanges,
		OmittedHeaderChanges:      omittedHeaderChanges,
		OmittedBodyAddedBytes:     omittedBodyAdded,
		OmittedBodyRemovedBytes:   omittedBodyRemoved,
		OmittedHeaderAddedBytes:   omittedHeaderAdded,
		OmittedHeaderRemovedBytes: omittedHeaderRemoved,
		TotalHeaderAddedBytes:     totalHeaderAdded,
		TotalHeaderRemovedBytes:   totalHeaderRemoved,
		ChangesSHA256:             hex.EncodeToString(combinedSum[:]),
		BodyChangesSHA256:         hex.EncodeToString(bodySum[:]),
		HeaderChangesSHA256:       hex.EncodeToString(headerSum[:]),
		BodyJCSSHA256:             forwardedJCSSHA256,
	}
	var overflowBuf bytes.Buffer
	enc := json.NewEncoder(&overflowBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(overflowDoc); err != nil {
		return text, nil
	}
	return text, bytes.TrimSuffix(overflowBuf.Bytes(), []byte("\n"))
}

// ---------------------------------------------------------------------------------------------------
// The relay's headers.
// ---------------------------------------------------------------------------------------------------

// stackFramingHeaders are egress's own (P5): the body's type and coding (S18 proved it JSON and egress forwards it as
// read), its length, the answer's coding, and the hop. stackRelayHeader passes over them; a relay's value for them
// is no change. Two take the relay's value afterwards (stackRelayFraming, stack_coding.go): a JSON content type, and
// the accept-encoding less the codings egress cannot decode, which is the one framing change recorded. `expect` is the
// relay's hop too: egress reads the whole body before it calls the vendor, so a 100-continue is met on the relay's
// connection (net/http answers it), and the vendor call has no expectation to carry.
var stackFramingHeaders = setOf("content-type", "content-encoding", "content-length", "accept-encoding", "host",
	"transfer-encoding", "connection", "te", "trailer", "upgrade", "keep-alive", "proxy-connection", "expect")

// stackAccountHeaders are refused (P6): they carry a second credential or choose the organization, project or
// workspace the account's key acts and bills as (DashScope's x-dashscope-workspace is OpenAI's openai-project).
var stackAccountHeaders = setOf("cookie", "proxy-authorization", "openai-organization", "openai-project", "x-dashscope-workspace")

// stackListHeaders are compared as lists of values (sameValues): the same betas in another spelling are no change.
var stackListHeaders = setOf("anthropic-beta", "openai-beta")

// stackRelayChangesOn is whether a registration's RewriteSpec carries `relay_changes: true`: the entry records the
// relay's own changes in the receipt (relay_stack.changed). Without it a relay's body change is refused and its
// headers are checked and replaced (S32, S32a), so the vendor gets the request as Gray stated it.
func stackRelayChangesOn(rewrite json.RawMessage) bool {
	object, ok := objectOf(jsontext.Value(bytes.TrimSpace(rewrite)))
	return ok && canonicalText(object.members["relay_changes"]) == "true"
}

// stackAccountRefusal is the first header name (in name order) a call under relay_changes may not send: an account
// header, or a credential header that is not this route's form (this route's are S15's, checked by stackCredential):
// another route's, or any of headers.go's protectedAuthHeaders, such as Google's x-goog-api-key.
func stackAccountRefusal(rt route, h http.Header) string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)
	for _, name := range names {
		if stackAccountHeaders[name] {
			return name
		}
		if !slices.Contains(stackCredentialHeaders[rt.name], name) {
			if protectedAuthHeaders[http.CanonicalHeaderKey(name)] {
				return name
			}
			for _, other := range stackCredentialHeaders {
				if slices.Contains(other, name) {
					return name
				}
			}
		}
	}
	return ""
}

// stackRelayHeader is the vendor header set of a call under relay_changes: Gray's own (stackVendorHeader, given as
// base, so the account's registered identity is the default for every name the relay does not send) with the
// relay's values in place of Gray's for every name the relay sent, except the credential headers (already the
// relay's), the framing headers and Gray's own `x-gray-*` names (the entry's headers to the container, which a
// container that forwards what it got passes on; never the vendor's). A name sent with only empty values is
// removed. It answers the changes against base, in name order; the change of a value that is not UTF-8, which is no receipt
// text, or of a header outside stackPublicHeaders carries no value.
//
// On an Anthropic OAuth call the OAuth beta stays in `anthropic-beta` whatever list the relay sends (P6): it is part of
// the credential's form, which egress owns, and without it the vendor refuses the credential. A list the relay sends
// gains it at its end; a list the relay removes leaves it alone.
func stackRelayHeader(rt route, base, relay http.Header, oauth bool) (http.Header, []stackChange) {
	out := base.Clone()
	values := map[string][]string{}
	names := make([]string, 0, len(relay))
	for name, list := range relay {
		lower := strings.ToLower(name)
		if stackFramingHeaders[lower] || strings.HasPrefix(lower, "x-gray-") || slices.Contains(stackCredentialHeaders[rt.name], lower) {
			continue
		}
		if _, seen := values[lower]; !seen {
			names = append(names, lower)
		}
		values[lower] = append(values[lower], list...)
	}
	sort.Strings(names)
	var changes []stackChange
	for _, name := range names {
		sent := joinValues("", values[name])
		if oauth && name == "anthropic-beta" {
			sent = strings.Join(orderedTokens(sent, []string{stackOAuthBeta}), ", ")
			values[name] = []string{sent}
		}
		key := http.CanonicalHeaderKey(name)
		current, present := out[key]
		before := joinValues("", current)
		switch {
		case strings.Trim(sent, " \t,") == "":
			if present {
				out.Del(key)
				changes = append(changes, stackChange{Op: "remove", Name: name, RemovedBytes: len(before)})
			}
			continue
		case present && (sent == before || stackListHeaders[name] && sameValues(sent, before, nil)):
			continue
		}
		out[key] = slices.Clone(values[name])
		change := stackChange{Op: "add", Name: name, AddedBytes: len(sent)}
		if stackPublicHeaders[name] && utf8.ValidString(sent) {
			change.Value = sent
		}
		if present {
			change.Op, change.RemovedBytes = "replace", len(before)
		}
		changes = append(changes, change)
	}
	return out, changes
}

// stackDecodableCodings are the content codings egress decodes, by lower-case name (RFC 9110 §8.4.1: `x-gzip` is
// `gzip`; RFC 7932 `br`; RFC 9659 `zstd`). `compress` (LZW) and anything else are not.
var stackDecodableCodings = setOf("gzip", "x-gzip", "deflate", "br", "zstd")

// stackContentType is a relay call's vendor Content-Type: the relay's one value when it names application/json with
// no parameter but a UTF-8 charset (S18 read the body as UTF-8 JSON; another charset would have the vendor read
// other text), else application/json as before.
func stackContentType(sent []string) string {
	if len(sent) != 1 {
		return "application/json"
	}
	mediaType, params, err := mime.ParseMediaType(sent[0])
	if err != nil || mediaType != "application/json" {
		return "application/json"
	}
	for name, value := range params {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return "application/json"
		}
	}
	return sent[0]
}

// stackAcceptEncoding is a relay call's vendor Accept-Encoding: the relay's field lines as it sent them when every
// element names identity or a coding egress decodes, else those elements in order with their parameters, joined with
// ", " (`identity` when none is left, since an empty or missing field would accept any coding), with the change
// that records the difference. No lines: the relay sent none, and the vendor gets none.
func stackAcceptEncoding(sent []string) ([]string, *stackChange) {
	if len(sent) == 0 {
		return nil, nil
	}
	var kept []string
	dropped := false
	for _, line := range sent {
		for _, element := range strings.Split(line, ",") {
			element = strings.Trim(element, " \t")
			if element == "" {
				continue
			}
			coding, _, _ := strings.Cut(element, ";")
			coding = strings.ToLower(strings.Trim(coding, " \t"))
			if coding == "identity" || stackDecodableCodings[coding] {
				kept = append(kept, element)
			} else {
				dropped = true
			}
		}
	}
	if !dropped {
		return slices.Clone(sent), nil
	}
	value := strings.Join(kept, ", ")
	if value == "" {
		value = "identity"
	}
	change := &stackChange{Op: "replace", Name: "accept-encoding", RemovedBytes: len(joinValues("", sent)), AddedBytes: len(value)}
	if utf8.ValidString(value) {
		change.Value = value
	}
	return []string{value}, change
}

// stackRelayFraming puts the relay's Content-Type and Accept-Encoding on a relay call's vendor header set (out, the
// result of stackRelayHeader, which leaves framing names to egress) and adds the coding change, if any, to
// changes in name order.
func stackRelayFraming(out, relay http.Header, changes []stackChange) []stackChange {
	out.Set("Content-Type", stackContentType(relay.Values("Content-Type")))
	values, change := stackAcceptEncoding(relay.Values("Accept-Encoding"))
	out.Del("Accept-Encoding")
	if values != nil {
		out["Accept-Encoding"] = values
	}
	if change == nil {
		return changes
	}
	at, _ := slices.BinarySearchFunc(changes, change.Name, func(c stackChange, name string) int { return strings.Compare(c.Name, name) })
	return slices.Insert(changes, at, *change)
}
