package main

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// maxSpecBytes is the whole-member cap from the E2 egress member of the sealed
// credential. The same cap applies to the per-request header: the two forms are
// one value, so a header the sidecar accepts is a bundle member the relay could
// have sealed (and the other way round).
const maxSpecBytes = 1024

// 255 is SOCKS5 RFC 1929's one-byte length field (and the same bound in relay-connector's
// E2 validation and relay-kit's source checks, F2 D15). D24 restricts the characters to
// printable ASCII 0x21-0x7e as well: no space, no control byte, no non-ASCII.
const maxCredentialBytes = 255

// specError is deliberately value-free. It names the member that failed (or a
// fixed reason) and never includes the host, username, password or the JSON
// text: the header is a relay secret and may reach a log or an error page.
type specError struct {
	reason string
}

func (e *specError) Error() string { return "egress spec: " + e.reason }

func specErr(reason string) error { return &specError{reason: reason} }

// egressSpec is the validated, structured form. The program never parses a URL
// string for it: the proxy URL is assembled from these fields with url.URL and
// url.UserPassword.
type egressSpec struct {
	kind     string
	host     string
	port     int
	username *string
	password *string
}

// optString and optInt reject explicit JSON null in a single pass while telling an absent member from a present one
// (D59: relay-connector's schema refuses explicit null, so the egress header refuses it too).
type optString struct {
	present bool
	value   string
}

func (o *optString) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return specErr("null member")
	}
	if err := jsonv2.UnmarshalDecode(dec, &o.value); err != nil {
		return err
	}
	o.present = true
	return nil
}

type optInt struct {
	present bool
	value   int
}

func (o *optInt) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return specErr("null member")
	}
	if err := jsonv2.UnmarshalDecode(dec, &o.value); err != nil {
		return err
	}
	o.present = true
	return nil
}

// wireSpec is the JSON shape used only to decode the header in one strict json/v2 pass: exact case-sensitive member
// names, no duplicate members, no unknown members, no explicit nulls, and no trailing tokens.
type wireSpec struct {
	Type     optString `json:"type"`
	Host     optString `json:"host"`
	Port     optInt    `json:"port"`
	Username optString `json:"username"`
	Password optString `json:"password"`
}

// parseEgressSpec turns the x-gray-egress header into a spec. Absent means
// direct (nil, nil). Present means exactly one value; an empty, duplicated or
// invalid value is refused before any dial.
func parseEgressSpec(values []string) (*egressSpec, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) != 1 {
		return nil, specErr("more than one header value")
	}
	raw := values[0]
	if len(raw) > maxSpecBytes {
		return nil, specErr("over 1024 bytes")
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, specErr("not a JSON object")
	}

	var wire wireSpec
	if err := jsonv2.Unmarshal([]byte(trimmed), &wire, jsonv2.RejectUnknownMembers(true)); err != nil {
		var se *specError
		if errors.As(err, &se) {
			return nil, se
		}
		return nil, specErr("not a JSON object")
	}

	if !wire.Type.present {
		return nil, specErr("type is missing")
	}
	switch wire.Type.value {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, specErr("type")
	}
	if !wire.Host.present || wire.Host.value == "" {
		return nil, specErr("host is missing")
	}
	if err := checkEgressHost(wire.Host.value); err != nil {
		return nil, err
	}
	if !wire.Port.present || wire.Port.value < 1 || wire.Port.value > 65535 {
		return nil, specErr("port")
	}
	if wire.Username.present != wire.Password.present {
		return nil, specErr("username and password must be both present or both absent")
	}
	var username, password *string
	if wire.Username.present {
		if !validCredential(wire.Username.value) {
			return nil, specErr("username")
		}
		if !validCredential(wire.Password.value) {
			return nil, specErr("password")
		}
		u, p := wire.Username.value, wire.Password.value
		username, password = &u, &p
	}
	return &egressSpec{
		kind:     wire.Type.value,
		host:     wire.Host.value,
		port:     wire.Port.value,
		username: username,
		password: password,
	}, nil
}

// checkEgressHost applies the E2 host rules: printable ASCII, no userinfo, no
// trailing dot, no backslash and no percent escape. A colon is allowed only for
// an IPv6 literal, and brackets are refused because the wire form is structured
// fields, not a URL (the program adds the brackets when it builds the proxy
// URL). Path, query and fragment delimiters are refused too: they cannot occur
// in a host and would make the value look like the URL string this format
// exists to avoid.
func checkEgressHost(host string) error {
	for i := 0; i < len(host); i++ {
		if host[i] < 0x21 || host[i] > 0x7e {
			return specErr("host is not printable ASCII")
		}
	}
	if strings.ContainsAny(host, "@\\%") {
		return specErr("host")
	}
	if strings.HasSuffix(host, ".") {
		return specErr("host has a trailing dot")
	}
	if strings.ContainsAny(host, "/?#") {
		return specErr("host")
	}
	if strings.ContainsAny(host, "[]") {
		return specErr("host has brackets")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return specErr("host")
	}
	return nil
}

// validCredential applies D24: at most 255 bytes and only printable ASCII 0x21-0x7e. Empty is
// valid ("both present and empty" is a defined proxy form), and the byte scan is exact because the
// accepted set is ASCII: a UTF-8 continuation byte is above 0x7e and is refused.
func validCredential(s string) bool {
	if len(s) > maxCredentialBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// proxyURL is the only place a proxy URL is made. There is no url.Parse of a
// header value anywhere in the program.
func (s *egressSpec) proxyURL() *url.URL {
	u := &url.URL{
		Scheme: s.kind,
		Host:   net.JoinHostPort(s.host, strconv.Itoa(s.port)),
	}
	if s.username != nil {
		u.User = url.UserPassword(*s.username, *s.password)
	}
	return u
}
