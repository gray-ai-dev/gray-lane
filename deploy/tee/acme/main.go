// gray-acme: the one-shot ACME client of the gray-lane image (D45, D133).
//
// D133: every run generates a new certificate key in memory and orders a new certificate for
// TLS_DOMAIN with the tls-alpn-01 challenge on 443; nothing is reused. The key and certificate are
// written only to ACME_KEY_DIR, which must be a memory filesystem (the lane's tmpfs), so the key
// never reaches a volume that another compose of the same app could mount. The persistent
// ACME_STATE_DIR (the lane-certs volume) holds ACME account state only, one subdirectory per CA.
// CAs are tried in order (Google Trust Services, then Let's Encrypt, by default); the first
// certificate obtained wins. The log names the issuing CA, the account URI (for the operator's CAA
// `accounturi` record) and the certificate's SHA-256; never key material or EAB values.
//
// docs/design/entry-replicas.md ER5: an entry replica (TLS_REPLICA_DOMAIN, set by the lane's entrypoint) orders one
// certificate for two names, the shared TLS_DOMAIN and its own replica name, and validates both by dns-01: the CA's
// tls-alpn-01 connection for the shared name would land on any replica. The challenge TXT record is written by the
// lane bridge (`acme.challenge`), never here: lego's own `httpreq` DNS provider posts `{fqdn, value}` to the
// entrypoint's unix socket (ACME_DNS01_SOCKET, on the lane-only /run/lane tmpfs), and the entrypoint signs the bridge
// call. So gray-acme holds no DNS credential and no bridge seed (D45, EI2). Without TLS_REPLICA_DOMAIN nothing of it
// is configured: the order is for TLS_DOMAIN alone, by tls-alpn-01, as before.
//
// With ACME_SELF_SIGNED=1 or -self-signed (selfsigned.go, docs/design/relay-outbound-only.md §3.9) it makes the same
// per-boot key and a certificate that key signs itself, with no CA, no account, no state directory and no network:
// the relay-stack layout's lane, which the entry reaches only by its attested SPKI.
//
// Exit codes: 0 a certificate was obtained; 1 an operational failure (every CA failed, a file could
// not be written); 2 the environment is not a valid configuration. The lane must not start without a
// certificate from this boot, so its caller treats any non-zero exit as fatal.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
)

const (
	// D133: Google Trust Services first (External Account Binding, 100 new orders per hour per
	// project), Let's Encrypt as the fallback (5 certificates per identifier set per 7 days, which a
	// reissue on every boot can exhaust).
	googleDirectory      = "https://dv.acme-v02.api.pki.goog/directory"
	letsEncryptDirectory = "https://acme-v02.api.letsencrypt.org/directory"

	defaultStateDir = "/certs"
	defaultKeyDir   = "/run/lane/tls"
	// D45: tls-alpn-01 is served on 443, the port the lane publishes, on every address. D133: the lane
	// entrypoint sets ACME_TLS_ALPN_ADDRESS to the lane's own LISTEN_ADDRESS, so the challenge listener
	// binds exactly where workerd will (the relay-stack layout's front address only, the simulator's
	// high port); the compose gate refuses the name in the measured compose.
	defaultChallengePort = "443"

	// D133: account state lives under <state>/accounts/<directory host>/, so two CAs never share an
	// account file and nothing at the top level of the state directory is ours any more.
	accountsDirName = "accounts"
	accountKeyFile  = "account.key"
	accountFile     = "account.json"
	certificateFile = "fullchain.pem"
	privateKeyFile  = "privkey.pem"
	// writeFile0600's temporary files, and the D96 `.gray-acme-live-*`/`.gray-acme-current-*` names.
	tempPrefix = ".gray-acme-"
	// The D96 symlink to the canonical pair.
	legacyCurrent = "current"
	// Maximum DNS names on one entry certificate, matching @gray/lane-wire ACME_NAMES_MAX (32).
	acmeNamesMax = 32
)

var defaultDirectories = []string{googleDirectory, letsEncryptDirectory}

// The DNS name the certificate is for. `localhost` is allowed for the simulator; production is a
// public hostname (D45).
var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Multi-label lower-case DNS hostname (2+ labels), matching app-compose TLS_HOST, entrypoint DNS_NAME,
// gateway entry.ts DNS_NAME, and @gray/lane-wire ACME_CHALLENGE_NAME_PATTERN.
var multiLabelDomainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func isDNSName(name string) bool {
	return len(name) > 0 && len(name) <= 253 && domainRE.MatchString(name)
}

// isCertifiableDNSName checks the unified multi-label DNS rule shared with Node and TypeScript:
// lower-case, 2+ labels, 1..253 bytes, labels 1..63 bytes, no whitespace, and not RFC 2606 `.invalid`.
func isCertifiableDNSName(name string) bool {
	return len(name) > 0 && len(name) <= 253 && multiLabelDomainRE.MatchString(name) && !strings.HasSuffix(name, ".invalid")
}

type config struct {
	// SelfSigned is self-signed mode (selfsigned.go): only KeyDir is set besides it.
	SelfSigned bool
	Domain     string
	// ReplicaDomain is an entry replica's own name (TLS_REPLICA_DOMAIN), or "" for a single entry. When set, the
	// certificate names Domain and ReplicaDomain (plus any ExtraDomains), and all are validated by dns-01 through DNS01Socket.
	ReplicaDomain string
	// ExtraDomains are additional SANs (TLS_EXTRA_DOMAINS) ordered alongside Domain (and ReplicaDomain, when set).
	// When non-empty, all names are validated by dns-01 through DNS01Socket.
	ExtraDomains []string
	// DNS01Socket is the entrypoint's unix socket lego's httpreq provider posts present and cleanup to; set exactly
	// when ReplicaDomain or ExtraDomains is set.
	DNS01Socket string
	// DNS01Resolvers are the simulator's DNS servers (host:port) for lego's propagation check; production leaves
	// them unset and lego uses the system's resolvers and the zone's authoritative servers.
	DNS01Resolvers []string
	CAs            []caEndpoint
	Email          string
	StateDir       string
	KeyDir         string
	// ChallengeHost is "" (every address) or an IP address; ChallengePort a TCP port.
	ChallengeHost string
	ChallengePort string
	EAB           *eabCredentials
}

// caEndpoint is one ACME directory. Host (with its port, if any) names the CA's account
// subdirectory and the CA in the log.
type caEndpoint struct {
	DirectoryURL string
	Host         string
}

// eabCredentials are the External Account Binding key id and base64url HMAC key. They are passed to
// lego only when registering at a CA whose directory sets externalAccountRequired, and never logged.
type eabCredentials struct {
	KID     string
	HMACKey string
}

// acmeClient is the part of lego this program needs for one CA. The fake in the tests implements it
// in-process, so the CA order, the account handling and the file layout are tested with no network.
type acmeClient interface {
	// ExternalAccountRequired is the directory's meta.externalAccountRequired.
	ExternalAccountRequired() bool
	// ResolveAccount returns the URI of the account that already exists for the client's key, or ""
	// when the CA answers accountDoesNotExist.
	ResolveAccount() (string, error)
	// Register creates the account for the client's key; eab is nil unless the directory requires it.
	Register(eab *eabCredentials) (string, error)
	// Obtain orders a certificate for names (the first is the shared name) with key and returns the PEM leaf and chain.
	Obtain(names []string, key crypto.Signer) ([]byte, error)
	// Details are what the CA and the ACME library said during this client's calls beyond their
	// errors: each authorization's and challenge's state and error, and lego's own lines (details.go).
	// The log prints them only when this CA fails.
	Details() []string
}

// clientFactory builds the client for one CA from the run's configuration (e-mail, challenge port).
// accountURI is "" when no URI is stored.
type clientFactory func(ca caEndpoint, cfg config, accountKey crypto.Signer, accountURI string) (acmeClient, error)

type deps struct {
	newClient clientFactory
	logf      func(format string, args ...any)
	// onMemoryFilesystem reports whether path is on tmpfs or ramfs; D133 writes the key nowhere else.
	onMemoryFilesystem func(path string) (bool, error)
	// now is the clock self-signed mode dates its certificate with; nil is time.Now.
	now func() time.Time
}

type usageError struct{ message string }

func (e *usageError) Error() string { return e.message }

func usagef(format string, args ...any) error {
	return &usageError{message: fmt.Sprintf(format, args...)}
}

func main() {
	code := runMainArgs(os.Args[1:], os.Getenv, deps{
		newClient:          newLegoClient,
		logf:               newAcmeJSONLogf(os.Stderr, time.Now),
		onMemoryFilesystem: onMemoryFilesystem,
	})
	os.Exit(code)
}

// runMain is main without arguments and without os.Exit, so the tests can assert every exit code.
func runMain(getenv func(string) string, d deps) int {
	return runMainArgs(nil, getenv, d)
}

// runMainArgs reads the one flag, -self-signed; anything else on the command line is a usage error (exit 2).
func runMainArgs(args []string, getenv func(string) string, d deps) int {
	flags := flag.NewFlagSet("gray-acme", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	selfSigned := flags.Bool(selfSignedFlag, false, "make a self-signed certificate for this boot's key instead of ordering one (no CA, no account)")
	if err := flags.Parse(args); err != nil {
		d.logf("gray-acme: %v", err)
		return 2
	}
	if flags.NArg() != 0 {
		d.logf("gray-acme: unexpected argument %q", flags.Arg(0))
		return 2
	}
	cfg, err := configFromEnvMode(getenv, *selfSigned)
	if err != nil {
		d.logf("gray-acme: %v", err)
		return 2
	}
	err = execute(cfg, d)
	if err != nil {
		d.logf("gray-acme: %s", oneLine(cfg.redact(err.Error())))
		var usage *usageError
		if errors.As(err, &usage) {
			return 2
		}
		return 1
	}
	return 0
}

// configFromEnvMode is configFromEnv with the -self-signed flag: the flag or ACME_SELF_SIGNED=1 picks self-signed mode.
func configFromEnvMode(getenv func(string) string, selfSignedFlagSet bool) (config, error) {
	selfSigned, err := selfSignedFromEnv(getenv)
	if err != nil {
		return config{}, err
	}
	if selfSigned || selfSignedFlagSet {
		return selfSignedConfigFromEnv(getenv)
	}
	return configFromEnv(getenv)
}

// configFromEnv reads ACME mode's settings.
func configFromEnv(getenv func(string) string) (config, error) {
	domain := strings.TrimSpace(getenv("TLS_DOMAIN"))
	if domain == "" {
		return config{}, usagef("TLS_DOMAIN is not set")
	}
	if !isDNSName(domain) {
		return config{}, usagef("TLS_DOMAIN %q is not a lower-case DNS name", domain)
	}

	// The pre-D133 single directory kept the certificate key on the persistent volume. Refuse it
	// instead of guessing, so a stale compose fails loudly rather than starting a lane without a key.
	if strings.TrimSpace(getenv("ACME_CERT_DIR")) != "" {
		return config{}, usagef("ACME_CERT_DIR is no longer read (D133): set ACME_STATE_DIR for the account state and ACME_KEY_DIR for the tmpfs that receives the key and certificate")
	}

	cas, err := directoriesFromEnv(getenv)
	if err != nil {
		return config{}, err
	}

	stateDir, err := absoluteDir(getenv, "ACME_STATE_DIR", defaultStateDir)
	if err != nil {
		return config{}, err
	}
	keyDir, err := absoluteDir(getenv, "ACME_KEY_DIR", defaultKeyDir)
	if err != nil {
		return config{}, err
	}
	if within(keyDir, stateDir) || within(stateDir, keyDir) {
		return config{}, usagef("ACME_KEY_DIR %q and ACME_STATE_DIR %q must not contain each other: the key must never be on the persistent volume", keyDir, stateDir)
	}

	email := strings.TrimSpace(getenv("ACME_EMAIL"))
	if email != "" && (!strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n")) {
		return config{}, usagef("ACME_EMAIL %q is not an e-mail address", email)
	}

	host, port, err := challengeAddress(strings.TrimSpace(getenv("ACME_TLS_ALPN_ADDRESS")))
	if err != nil {
		return config{}, err
	}

	replica, extraDomains, socket, resolvers, err := dns01FromEnv(getenv, domain)
	if err != nil {
		return config{}, err
	}

	// The messages below never include the values: they are credentials.
	kid := strings.TrimSpace(getenv("ACME_EAB_KID"))
	hmacKey := strings.TrimSpace(getenv("ACME_EAB_HMAC_KEY"))
	var eab *eabCredentials
	switch {
	case kid == "" && hmacKey == "":
	case kid == "" || hmacKey == "":
		return config{}, usagef("ACME_EAB_KID and ACME_EAB_HMAC_KEY must be set together")
	default:
		// The two encodings lego's NewEAB accepts (acme/api/account.go, decodeEABHmac).
		if _, err := base64.RawURLEncoding.DecodeString(hmacKey); err != nil {
			if _, err := base64.URLEncoding.DecodeString(hmacKey); err != nil {
				return config{}, usagef("ACME_EAB_HMAC_KEY is not base64url")
			}
		}
		eab = &eabCredentials{KID: kid, HMACKey: hmacKey}
	}

	return config{Domain: domain, ReplicaDomain: replica, ExtraDomains: extraDomains, DNS01Socket: socket, DNS01Resolvers: resolvers, CAs: cas, Email: email, StateDir: stateDir, KeyDir: keyDir, ChallengeHost: host, ChallengePort: port, EAB: eab}, nil
}

// dns01FromEnv reads an entry replica's or multi-SAN order's settings (docs/design/entry-replicas.md ER5):
// TLS_REPLICA_DOMAIN and/or TLS_EXTRA_DOMAINS require ACME_DNS01_SOCKET, and ACME_DNS01_RESOLVERS (the simulator's)
// is accepted only with them. A single entry sets none, and its order is tls-alpn-01 for TLS_DOMAIN alone.
func dns01FromEnv(getenv func(string) string, domain string) (string, []string, string, []string, error) {
	replica := getenv("TLS_REPLICA_DOMAIN")
	rawExtra := getenv("TLS_EXTRA_DOMAINS")
	socket := strings.TrimSpace(getenv("ACME_DNS01_SOCKET"))
	resolverList := strings.TrimSpace(getenv("ACME_DNS01_RESOLVERS"))
	if replica != "" {
		if !isCertifiableDNSName(replica) {
			return "", nil, "", nil, usagef("TLS_REPLICA_DOMAIN %q is not a lower-case DNS name", replica)
		}
		if replica == domain {
			return "", nil, "", nil, usagef("TLS_REPLICA_DOMAIN is TLS_DOMAIN: a replica's name is a name of its own (docs/design/entry-replicas.md ER2)")
		}
	}
	var extraDomains []string
	if rawExtra != "" {
		seen := map[string]bool{}
		for _, name := range strings.Split(rawExtra, ",") {
			if name == "" {
				return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS has an empty entry")
			}
			if !isCertifiableDNSName(name) {
				return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS entry %q is not a lower-case DNS name", name)
			}
			if name == domain {
				return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS entry %q is TLS_DOMAIN: extra names must be distinct from the shared name", name)
			}
			if replica != "" && name == replica {
				return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS entry %q is TLS_REPLICA_DOMAIN: extra names must be distinct from the replica name", name)
			}
			if seen[name] {
				return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS lists %q more than once", name)
			}
			seen[name] = true
			extraDomains = append(extraDomains, name)
		}
	}
	totalNames := 1 + len(extraDomains)
	if replica != "" {
		totalNames++
	}
	if totalNames > acmeNamesMax {
		return "", nil, "", nil, usagef("certificate requests %d DNS names, exceeding ACME_NAMES_MAX (%d)", totalNames, acmeNamesMax)
	}
	if replica == "" && len(extraDomains) == 0 {
		if socket != "" || resolverList != "" {
			return "", nil, "", nil, usagef("ACME_DNS01_SOCKET or ACME_DNS01_RESOLVERS is set without TLS_REPLICA_DOMAIN or TLS_EXTRA_DOMAINS: only an entry replica or multi-SAN order uses dns-01; a single entry orders by tls-alpn-01 (D45)")
		}
		return "", nil, "", nil, nil
	}
	if socket == "" {
		switch {
		case replica != "" && len(extraDomains) == 0:
			return "", nil, "", nil, usagef("TLS_REPLICA_DOMAIN is set without ACME_DNS01_SOCKET: an entry replica orders by dns-01 through the entrypoint's endpoint (docs/design/entry-replicas.md ER5)")
		case replica == "":
			return "", nil, "", nil, usagef("TLS_EXTRA_DOMAINS is set without ACME_DNS01_SOCKET: a multi-SAN order uses dns-01 through the entrypoint's endpoint")
		default:
			return "", nil, "", nil, usagef("TLS_REPLICA_DOMAIN and TLS_EXTRA_DOMAINS are set without ACME_DNS01_SOCKET: a multi-SAN order uses dns-01 through the entrypoint's endpoint")
		}
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return "", nil, "", nil, usagef("ACME_DNS01_SOCKET %q is not a clean absolute path", socket)
	}
	var resolvers []string
	if resolverList != "" {
		for _, entry := range strings.Split(resolverList, ",") {
			address := strings.TrimSpace(entry)
			host, port, err := net.SplitHostPort(address)
			if err != nil || net.ParseIP(host) == nil {
				return "", nil, "", nil, usagef("ACME_DNS01_RESOLVERS entry %q is not ip:port", address)
			}
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
				return "", nil, "", nil, usagef("ACME_DNS01_RESOLVERS entry %q does not name a port", address)
			}
			resolvers = append(resolvers, address)
		}
	}
	return replica, extraDomains, socket, resolvers, nil
}

// names are the certificate's names, the shared name first, followed by the replica name (when set) and any extra SANs.
func (cfg config) names() []string {
	out := make([]string, 0, 1+1+len(cfg.ExtraDomains))
	out = append(out, cfg.Domain)
	if cfg.ReplicaDomain != "" {
		out = append(out, cfg.ReplicaDomain)
	}
	out = append(out, cfg.ExtraDomains...)
	return out
}

// namesText is names for the log: TLS_DOMAIN alone, as before, for a single entry.
func (cfg config) namesText() string {
	return strings.Join(cfg.names(), ", ")
}

// challengeAddress reads ACME_TLS_ALPN_ADDRESS, `host:port` in workerd's LISTEN_ADDRESS form: `*` or an
// empty host is every address, otherwise the host is an IP address (a name would be resolved to pick
// the listener). Unset is every address on 443.
func challengeAddress(text string) (string, string, error) {
	if text == "" {
		return "", defaultChallengePort, nil
	}
	host, port, err := net.SplitHostPort(text)
	if err != nil {
		return "", "", usagef("ACME_TLS_ALPN_ADDRESS %q is not host:port", text)
	}
	if host == "*" {
		host = ""
	}
	if host != "" && net.ParseIP(host) == nil {
		return "", "", usagef("ACME_TLS_ALPN_ADDRESS %q does not name an IP address or *", text)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", "", usagef("ACME_TLS_ALPN_ADDRESS %q does not name a TCP port", text)
	}
	return host, port, nil
}

// directoriesFromEnv reads ACME_DIRECTORY_URLS (comma separated, in order) or the one-element
// ACME_DIRECTORY_URL; setting both is ambiguous and refused.
func directoriesFromEnv(getenv func(string) string) ([]caEndpoint, error) {
	list := strings.TrimSpace(getenv("ACME_DIRECTORY_URLS"))
	single := strings.TrimSpace(getenv("ACME_DIRECTORY_URL"))
	var raw []string
	switch {
	case list != "" && single != "":
		return nil, usagef("set ACME_DIRECTORY_URLS or ACME_DIRECTORY_URL, not both")
	case list != "":
		raw = strings.Split(list, ",")
	case single != "":
		raw = []string{single}
	default:
		raw = defaultDirectories
	}
	seen := map[string]bool{}
	var cas []caEndpoint
	for _, entry := range raw {
		directory := strings.TrimSpace(entry)
		if directory == "" {
			return nil, usagef("ACME_DIRECTORY_URLS has an empty entry")
		}
		parsed, err := url.Parse(directory)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return nil, usagef("ACME directory %q is not an https URL", directory)
		}
		if !validHost(parsed) {
			return nil, usagef("ACME directory %q does not have a lower-case DNS name or IP address as its host", directory)
		}
		if seen[parsed.Host] {
			return nil, usagef("ACME directory host %s is listed twice; each CA keeps one account directory per host", parsed.Host)
		}
		seen[parsed.Host] = true
		cas = append(cas, caEndpoint{DirectoryURL: directory, Host: parsed.Host})
	}
	return cas, nil
}

// validHost keeps the account subdirectory name a plain host[:port]: no path separator and no dot
// segment can come from a directory URL.
func validHost(parsed *url.URL) bool {
	hostname := parsed.Hostname()
	if net.ParseIP(hostname) == nil && (len(hostname) > 253 || !domainRE.MatchString(hostname)) {
		return false
	}
	if port := parsed.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

func absoluteDir(getenv func(string) string, name, fallback string) (string, error) {
	dir := strings.TrimSpace(getenv(name))
	if dir == "" {
		dir = fallback
	}
	if !filepath.IsAbs(dir) {
		return "", usagef("%s %q is not an absolute path", name, dir)
	}
	dir = filepath.Clean(dir)
	if dir == "/" {
		return "", usagef("%s must not be the filesystem root", name)
	}
	return dir, nil
}

// within reports whether path is parent or below it. Both are clean absolute paths.
func within(path, parent string) bool {
	return path == parent || strings.HasPrefix(path, parent+string(filepath.Separator))
}

// redact removes the EAB values from text that may echo a CA's answer.
func (cfg config) redact(text string) string {
	if cfg.EAB == nil {
		return text
	}
	return strings.NewReplacer(cfg.EAB.HMACKey, "[redacted]", cfg.EAB.KID, "[redacted]").Replace(text)
}

// execute is one boot: a fresh key, then each CA in order until one issues (or, in self-signed mode, the key's own
// certificate).
func execute(cfg config, d deps) error {
	if cfg.SelfSigned {
		return executeSelfSigned(cfg, d)
	}
	if err := prepareKeyDir(cfg.KeyDir, d.onMemoryFilesystem); err != nil {
		return err
	}
	if err := secureDir(cfg.StateDir); err != nil {
		return err
	}
	removed, err := removeLegacyCertificate(cfg.StateDir)
	if err != nil {
		return err
	}
	if len(removed) > 0 {
		d.logf("gray-acme: removed the pre-D133 certificate key and certificate from %s: %s", cfg.StateDir, strings.Join(removed, ", "))
	}

	// D133: one key per boot, generated here and written only to the key directory.
	key, err := generateKey()
	if err != nil {
		return fmt.Errorf("generate the certificate key: %w", err)
	}
	if cfg.DNS01Socket != "" {
		d.logf("gray-acme: challenge=dns-01 names=%s (the lane bridge writes the TXT record through the entrypoint)", cfg.namesText())
	}
	tried := make([]string, 0, len(cfg.CAs))
	for i, ca := range cfg.CAs {
		tried = append(tried, ca.Host)
		d.logf("gray-acme: ca=%s (%d of %d)", ca.Host, i+1, len(cfg.CAs))
		leaf, certPEM, err := obtainFrom(ca, cfg, key, d.newClient, d.logf)
		if err != nil {
			// One line each, so the lane's entrypoint can report them to the bridge line by line
			// (deploy/tee/bin/entrypoint.mjs): the reason, then what the CA and lego said.
			d.logf("gray-acme: ca=%s failed: %s", ca.Host, oneLine(cfg.redact(err.Error())))
			for _, detail := range detailsOf(err) {
				d.logf("gray-acme: ca=%s detail: %s", ca.Host, oneLine(cfg.redact(detail)))
			}
			continue
		}
		if err := writeFile0600(filepath.Join(cfg.KeyDir, privateKeyFile), certcrypto.PEMEncode(key)); err != nil {
			return err
		}
		if err := writeFile0600(filepath.Join(cfg.KeyDir, certificateFile), certPEM); err != nil {
			return err
		}
		d.logf("gray-acme: issued_by=%s", ca.Host)
		d.logf("gray-acme: certificate_sha256=%s", certificateSHA256(leaf))
		d.logf("gray-acme: obtained certificate for %s from %s, valid until %s", cfg.namesText(), ca.Host, leaf.NotAfter.UTC().Format(time.RFC3339))
		return nil
	}
	return fmt.Errorf("no CA issued a certificate for %s (tried %s)", cfg.namesText(), strings.Join(tried, ", "))
}

// obtainFrom loads or creates this CA's account and orders one certificate for key. Once the client
// exists, an error carries the client's details (detailsOf). The entries of one machine share the state
// directory: one of them at a time reads and registers the account (lockAccount), and they order at once.
func obtainFrom(ca caEndpoint, cfg config, key crypto.Signer, newClient clientFactory, logf func(string, ...any)) (leaf *x509.Certificate, certPEM []byte, err error) {
	dir := filepath.Join(cfg.StateDir, accountsDirName, ca.Host)
	unlock, err := lockAccount(dir)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	accountKey, accountURI, err := readAccount(dir)
	if err != nil {
		return nil, nil, err
	}
	stored := accountKey != nil
	if !stored {
		accountKey, err = generateKey()
		if err != nil {
			return nil, nil, fmt.Errorf("generate the ACME account key: %w", err)
		}
	}
	client, err := newClient(ca, cfg, accountKey, accountURI)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME client: %w", err)
	}
	defer func() {
		if err != nil {
			if details := client.Details(); len(details) > 0 {
				err = &detailedError{err: err, details: details}
			}
		}
	}()

	uri := accountURI
	if uri == "" && stored {
		// A key without its URI: a crash between account.key and account.json, or a registration
		// whose answer was lost. Ask for the account by key first; the EAB that created it is spent.
		uri, err = client.ResolveAccount()
		if err != nil {
			return nil, nil, err
		}
	}
	if uri == "" {
		var eab *eabCredentials
		if client.ExternalAccountRequired() {
			if cfg.EAB == nil {
				return nil, nil, fmt.Errorf("the directory requires External Account Binding and %s holds no account: set ACME_EAB_KID and ACME_EAB_HMAC_KEY", dir)
			}
			eab = cfg.EAB
		}
		if !stored {
			// An EAB registers exactly one account (GTS). Persist the key before registering, so a
			// registration whose answer is lost is recovered by key on the next boot, not orphaned.
			if err := writeFile0600(filepath.Join(dir, accountKeyFile), certcrypto.PEMEncode(accountKey)); err != nil {
				return nil, nil, err
			}
		}
		uri, err = client.Register(eab)
		if err != nil {
			return nil, nil, fmt.Errorf("register: %w", err)
		}
	}
	if uri == "" {
		return nil, nil, fmt.Errorf("the ACME account has no URI")
	}
	if uri != accountURI {
		if err := writeAccountURI(dir, uri); err != nil {
			return nil, nil, err
		}
	}
	// Logged before ordering: if the order fails (for example because the CAA record does not name
	// this account yet), the operator still has the value the record must carry.
	logf("gray-acme: account_uri=%s", uri)
	unlock()

	certPEM, err = client.Obtain(cfg.names(), key)
	if err != nil {
		return nil, nil, fmt.Errorf("obtain a certificate for %s: %w", cfg.namesText(), err)
	}
	leaf, err = parseLeaf(certPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("the CA returned no usable leaf certificate: %w", err)
	}
	for _, name := range cfg.names() {
		if err := leaf.VerifyHostname(name); err != nil {
			return nil, nil, fmt.Errorf("the CA returned a certificate that does not name %s: %w", name, err)
		}
	}
	if !samePublicKey(key, leaf) {
		return nil, nil, fmt.Errorf("the CA returned a certificate for a different key")
	}
	return leaf, certPEM, nil
}

// prepareKeyDir creates the key directory, refuses anything but a memory filesystem, and removes a
// key or certificate an earlier run in the same tmpfs left, so a failed run never leaves a pair.
func prepareKeyDir(dir string, onMemoryFilesystem func(string) (bool, error)) error {
	if err := secureDir(dir); err != nil {
		return err
	}
	memory, err := onMemoryFilesystem(dir)
	if err != nil {
		return err
	}
	if !memory {
		return usagef("ACME_KEY_DIR %s is not on a tmpfs: D133 keeps the certificate key in memory only", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()
	for _, entry := range entries {
		name := entry.Name()
		if name == privateKeyFile || name == certificateFile || strings.HasPrefix(name, tempPrefix) {
			if err := root.RemoveAll(name); err != nil {
				return fmt.Errorf("remove %s: %w", filepath.Join(dir, name), err)
			}
		}
	}
	return nil
}

// removeLegacyCertificate deletes the certificate key and certificate the pre-D133 layout kept at the
// top of the state directory: the two files, D96's `current` symlink and its `.gray-acme-*` targets
// and switch links. A top-level account.key/account.json from that layout is left alone; it is not
// read (accounts are per CA now) and an account key does not let anyone present the lane's SPKI.
func removeLegacyCertificate(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()
	var removed []string
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == privateKeyFile, name == certificateFile, name == legacyCurrent,
			strings.HasPrefix(name, legacyCurrent+"-"), strings.HasPrefix(name, tempPrefix):
		default:
			continue
		}
		if err := root.RemoveAll(name); err != nil {
			return removed, fmt.Errorf("remove %s: %w", filepath.Join(dir, name), err)
		}
		removed = append(removed, name)
	}
	if len(removed) > 0 {
		if err := syncDir(dir); err != nil {
			return removed, fmt.Errorf("sync %s: %w", dir, err)
		}
	}
	return removed, nil
}

type accountRecord struct {
	URI string `json:"uri"`
}

// readAccount returns the stored account key and URI of one CA; either may be absent. A URI without
// its key cannot sign anything and is refused rather than silently replaced.
func readAccount(dir string) (crypto.Signer, string, error) {
	if err := secureDir(dir); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()

	keyPath := filepath.Join(dir, accountKeyFile)
	keyExists, err := existsRegularInRoot(root, dir, accountKeyFile)
	if err != nil {
		return nil, "", err
	}
	var key crypto.Signer
	if keyExists {
		keyPEM, err := readRegularFromRoot(root, dir, accountKeyFile)
		if err != nil {
			return nil, "", err
		}
		key, err = parseSignerPEM(keyPath, keyPEM)
		if err != nil {
			return nil, "", err
		}
	}
	recordPath := filepath.Join(dir, accountFile)
	recordExists, err := existsRegularInRoot(root, dir, accountFile)
	if err != nil {
		return nil, "", err
	}
	if !recordExists {
		return key, "", nil
	}
	if key == nil {
		return nil, "", fmt.Errorf("%s exists but %s does not", recordPath, keyPath)
	}
	data, err := readRegularFromRoot(root, dir, accountFile)
	if err != nil {
		return nil, "", err
	}
	var record accountRecord
	if err := jsonv2.Unmarshal(data, &record, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, "", fmt.Errorf("parse %s: %w", recordPath, err)
	}
	if record.URI == "" {
		return nil, "", fmt.Errorf("%s holds no account URI", recordPath)
	}
	return key, record.URI, nil
}

func writeAccountURI(dir, uri string) error {
	data, err := json.Marshal(accountRecord{URI: uri})
	if err != nil {
		return err
	}
	return writeFile0600(filepath.Join(dir, accountFile), append(data, '\n'))
}

func certificateSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func generateKey() (crypto.Signer, error) {
	return certcrypto.GeneratePrivateKey(certcrypto.EC256)
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := readFileNoSymlink(path)
	if err != nil {
		return nil, err
	}
	leaf, err := parseLeaf(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return leaf, nil
}

func readSigner(path string) (crypto.Signer, error) {
	keyPEM, err := readFileNoSymlink(path)
	if err != nil {
		return nil, err
	}
	return parseSignerPEM(path, keyPEM)
}

func parseSignerPEM(path string, keyPEM []byte) (crypto.Signer, error) {
	// lego v5 parses the SEC1 `EC PRIVATE KEY` blocks lego v4 wrote as well as the PKCS#8
	// `PRIVATE KEY` blocks it writes itself, so an account stored before the upgrade is still read.
	signer, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return signer, nil
}

func validateBaseName(path string) (string, string, error) {
	base := filepath.Base(path)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, os.PathSeparator) {
		return "", "", fmt.Errorf("invalid target filename %q", path)
	}
	return filepath.Dir(path), base, nil
}

func existsRegularInRoot(root *os.Root, dir, name string) (bool, error) {
	fi, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", filepath.Join(dir, name), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing symlink %s", filepath.Join(dir, name))
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("refusing non-regular file %s", filepath.Join(dir, name))
	}
	return true, nil
}

func readRegularFromRoot(root *os.Root, dir, name string) ([]byte, error) {
	full := filepath.Join(dir, name)
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", full, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("read %s: refusing symlink", full)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: refusing non-regular file", full)
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", full, err)
	}
	return data, nil
}

func readFileNoSymlink(path string) ([]byte, error) {
	dir, base, err := validateBaseName(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer root.Close()
	return readRegularFromRoot(root, dir, base)
}

func syncDir(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	return nil
}

func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure %s: %w", dir, err)
	}
	return nil
}

// writeFile0600 writes through a temporary file and a rename inside a kernel-confined os.Root, so a
// reader never sees a partly written file and a symlink at path cannot redirect or escape writes.
// On the state volume the fsync makes the account survive a crash; on the key tmpfs it is a no-op
// and the rename alone is what matters.
func writeFile0600(path string, data []byte) error {
	dir, base, err := validateBaseName(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer root.Close()

	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("create a temporary file for %s: %w", path, err)
	}
	tmpName := tempPrefix + hex.EncodeToString(suffix[:])
	file, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create a temporary file for %s: %w", path, err)
	}
	temporary := filepath.Join(dir, tmpName)
	defer root.Remove(tmpName)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return fmt.Errorf("chmod %s: %w", temporary, err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write %s: %w", temporary, err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync %s: %w", temporary, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", temporary, err)
	}
	if fi, err := root.Lstat(base); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to replace symlink %s", path)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace non-regular file %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if err := root.Rename(tmpName, base); err != nil {
		return fmt.Errorf("rename %s to %s: %w", temporary, path, err)
	}
	return syncDir(dir)
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func samePublicKey(key crypto.Signer, cert *x509.Certificate) bool {
	return publicKeysEqual(key.Public(), cert.PublicKey)
}

func publicKeysEqual(left, right crypto.PublicKey) bool {
	leftDER, err := x509.MarshalPKIXPublicKey(left)
	if err != nil {
		return false
	}
	rightDER, err := x509.MarshalPKIXPublicKey(right)
	if err != nil {
		return false
	}
	return string(leftDER) == string(rightDER)
}
