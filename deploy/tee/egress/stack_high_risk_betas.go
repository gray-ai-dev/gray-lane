package main

// Closed high-risk anthropic-beta blocklist (P1-280).
//
// stack-high-risk-betas.json in this directory is a byte-for-byte copy of the canonical source of truth
// at workers/packages/lane-wire/policy/stack-high-risk-betas.json (Docker builds copy only deploy/tee/egress/);
// TestStackHighRiskBetasMatchCanonical fails on any drift between the two files and the TS module.
//
// Under default relay_changes: "allow" mode, normal subscription compatibility betas (such as
// claude-code-20250219) remain allowed and are recorded in relay_stack.changed. Only relay-added tokens
// matching a rule in this closed list are flagged: observed and counted in Step 1 (default), and refused
// with stack_high_risk_beta_refused when -stack-enforce-high-risk-beta is enabled (Step 2).
// Client-sent betas always pass through unchanged, and oauth-2025-04-20 is always exempt on Anthropic OAuth.

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

//go:embed stack-high-risk-betas.json
var stackHighRiskBetasJSON []byte

const (
	stackHighRiskBetaPolicyID     = "gray-stack-high-risk-betas-v1"
	stackHighRiskBetaHeader       = "anthropic-beta"
	stackHighRiskBetaObserveEvent = "relay_high_risk_beta_observed"
)

type highRiskBetaRule struct {
	ID       string `json:"id"`
	Prefix   string `json:"prefix"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
}

type highRiskBetaDocument struct {
	ID              string             `json:"id"`
	Version         int                `json:"version"`
	Header          string             `json:"header"`
	OAuthExemptBeta string             `json:"oauth_exempt_beta"`
	RefusalCode     string             `json:"refusal_code"`
	ObserveEvent    string             `json:"observe_event"`
	Rules           []highRiskBetaRule `json:"rules"`
}

var stackHighRiskBetaCategories = setOf("billing_multiplier", "data_retention", "vendor_fetch")

// stackHighRiskBetas is loaded once at process startup; a malformed embedded spec fails closed immediately.
var stackHighRiskBetas = mustLoadStackHighRiskBetas(stackHighRiskBetasJSON)

func mustLoadStackHighRiskBetas(document []byte) highRiskBetaDocument {
	spec, err := loadStackHighRiskBetas(document)
	if err != nil {
		panic("stack-high-risk-betas.json: " + err.Error())
	}
	return spec
}

func loadStackHighRiskBetas(document []byte) (highRiskBetaDocument, error) {
	if err := checkStrictJSON(document); err != nil {
		return highRiskBetaDocument{}, err
	}
	var spec highRiskBetaDocument
	dec := json.NewDecoder(bytes.NewReader(document))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return highRiskBetaDocument{}, err
	}
	if spec.ID != stackHighRiskBetaPolicyID || spec.Version != 1 {
		return highRiskBetaDocument{}, errors.New("unexpected policy id or version")
	}
	if spec.Header != stackHighRiskBetaHeader {
		return highRiskBetaDocument{}, errors.New("header must be anthropic-beta")
	}
	if spec.OAuthExemptBeta != stackOAuthBeta {
		return highRiskBetaDocument{}, errors.New("oauth_exempt_beta must match stackOAuthBeta")
	}
	if spec.RefusalCode != errStackHighRiskBetaRefused {
		return highRiskBetaDocument{}, errors.New("refusal_code must match errStackHighRiskBetaRefused")
	}
	if spec.ObserveEvent != stackHighRiskBetaObserveEvent {
		return highRiskBetaDocument{}, errors.New("observe_event must match stackHighRiskBetaObserveEvent")
	}
	if len(spec.Rules) == 0 {
		return highRiskBetaDocument{}, errors.New("rules must be non-empty")
	}
	prevID := ""
	seen := map[string]bool{}
	for _, rule := range spec.Rules {
		if rule.ID == "" || rule.ID != strings.ToLower(rule.ID) || seen[rule.ID] {
			return highRiskBetaDocument{}, fmt.Errorf("invalid or duplicate rule id %q", rule.ID)
		}
		if prevID != "" && rule.ID <= prevID {
			return highRiskBetaDocument{}, fmt.Errorf("rules must be sorted by id (%q after %q)", rule.ID, prevID)
		}
		if rule.Prefix != rule.ID+"-" {
			return highRiskBetaDocument{}, fmt.Errorf("rule %q prefix %q must equal id+\"-\"", rule.ID, rule.Prefix)
		}
		if !stackHighRiskBetaCategories[rule.Category] {
			return highRiskBetaDocument{}, fmt.Errorf("rule %q has unknown category %q", rule.ID, rule.Category)
		}
		if strings.TrimSpace(rule.Reason) == "" {
			return highRiskBetaDocument{}, fmt.Errorf("rule %q must have a non-empty reason", rule.ID)
		}
		if stackOAuthBeta == rule.ID || strings.HasPrefix(stackOAuthBeta, rule.Prefix) {
			return highRiskBetaDocument{}, fmt.Errorf("rule %q must not match oauth_exempt_beta %q", rule.ID, stackOAuthBeta)
		}
		seen[rule.ID] = true
		prevID = rule.ID
	}
	return spec, nil
}

// matchHighRiskAnthropicBeta matches one anthropic-beta token (trimmed and lower-cased) against the closed
// high-risk blocklist. oauth-2025-04-20 never matches.
func matchHighRiskAnthropicBeta(token string) (highRiskBetaRule, bool) {
	lower := strings.ToLower(strings.Trim(token, " \t"))
	if lower == "" || lower == stackOAuthBeta {
		return highRiskBetaRule{}, false
	}
	for _, rule := range stackHighRiskBetas.Rules {
		if lower == rule.ID || strings.HasPrefix(lower, rule.Prefix) {
			return rule, true
		}
	}
	return highRiskBetaRule{}, false
}

// stackRelayHighRiskBetas returns the distinct closed high-risk rules (sorted by rule ID) matched by any
// relay-added anthropic-beta token on an Anthropic call. Client-sent betas (case-insensitive) always pass
// through unchanged, and oauth-2025-04-20 is always exempt on Anthropic OAuth calls.
func stackRelayHighRiskBetas(req *stackRequest, relay http.Header, oauth bool) []highRiskBetaRule {
	if req.vendor != "anthropic" {
		return nil
	}
	var relayRaw string
	for name, values := range relay {
		if strings.EqualFold(name, stackHighRiskBetaHeader) {
			relayRaw = joinValues(relayRaw, values)
		}
	}
	if relayRaw == "" {
		return nil
	}
	exempt := map[string]bool{}
	for token := range listValues(req.headers[stackHighRiskBetaHeader]) {
		exempt[strings.ToLower(token)] = true
	}
	if oauth {
		exempt[stackOAuthBeta] = true
	}
	seen := map[string]bool{}
	var matched []highRiskBetaRule
	for token := range listValues(relayRaw) {
		lower := strings.ToLower(token)
		if exempt[lower] {
			continue
		}
		rule, ok := matchHighRiskAnthropicBeta(lower)
		if ok && !seen[rule.ID] {
			seen[rule.ID] = true
			matched = append(matched, rule)
		}
	}
	slices.SortFunc(matched, func(a, b highRiskBetaRule) int { return strings.Compare(a.ID, b.ID) })
	return matched
}

// highRiskBetaRefusalDetail formats the actionable 422 detail string for a closed high-risk beta rule.
// It names only the closed rule ID, its category, and the anthropic-beta header — never raw relay input.
func highRiskBetaRefusalDetail(rule highRiskBetaRule) string {
	return fmt.Sprintf("relay-added %s matches disallowed high-risk beta %q (category: %s); remove it from the relay's %s header (client-sent betas and %s on OAuth accounts remain allowed)",
		stackHighRiskBetaHeader, rule.ID, rule.Category, stackHighRiskBetaHeader, stackOAuthBeta)
}
