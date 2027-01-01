package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// config is every setting, from flags, else from PEERLINK_<FLAG> in the environment, else the default. The
// defaults are docs/design/relay-outbound-only.md §3.4, §3.5 and §3.6's values.
type config struct {
	role   string
	socket string

	// Front role (front.go): where clients connect, and workerd behind it.
	listen string
	to     string
	// The entries of one machine instead of one workerd (front_sets.go).
	sets []string
	// Pass everything on as if the front were absent, and count (front_observe.go).
	observe bool

	// The session's multiplexer (§3.4).
	keepAliveInterval time.Duration
	pingTimeout       time.Duration
	writeTimeout      time.Duration
	maxStreamWindow   uint
	acceptBacklog     int
	maxMessage        int
	streamOpenTimeout time.Duration

	// Entry role (§3.5, §5).
	maxSessionsPerKeyset          int
	maxCosignedUnverifiedPerRelay int
	maxCosignedUnverifiedSessions int
	maxUnverifiedPerKeyset        int
	maxUnverifiedPerRelay         int
	maxUnverifiedSessions         int
	maxSessions                   int
	maxStreamsPerSession          int
	unverifiedTTL                 time.Duration
	attachHandshakeTimeout        time.Duration
	attachHandshakeGrace          time.Duration
	maxTunnelsPerRelay            int
	maxAuthTunnelsPerRelay        int
	maxPublicTunnelsPerRelay      int
	maxTunnels                    int
	maxAuthTunnels                int
	maxPublicTunnels              int
	tunnelHandshakeTimeout        time.Duration
	tunnelHandshakeGrace          time.Duration
	tunnelIdleTimeout             time.Duration
	publicTunnelMaxLifetime       time.Duration
	authTunnelMaxLifetime         time.Duration

	// VM role (§3.6).
	lane             string
	sessionsPerEntry int
	stagger          time.Duration
	jitter           time.Duration
	backoffMin       time.Duration
	backoffMax       time.Duration
	backoffReset     time.Duration
	dialTimeout      time.Duration
	// entryAddrs maps an entry's TLS server name to the address dialed for it. An entry absent here is dialed by
	// its name on 443 through Cloudflare (§3.2). An IP:port lets a VM reach the entry's direct port inside Phala's
	// network instead; the server name (SNI and the certificate name check) stays the entry's name, and the
	// attested SPKI pin stays the trust anchor (§3.3).
	entryAddrs map[string]string
}

func defaultConfig() config {
	return config{
		keepAliveInterval:             10 * time.Second, // below the 20 s idle close through Spectrum (G8)
		pingTimeout:                   30 * time.Second, // §3.6
		writeTimeout:                  10 * time.Second,
		maxStreamWindow:               1 << 20, // one SSE stream is never held to yamux's 256 KiB default
		acceptBacklog:                 512,
		maxMessage:                    64 << 10, // below workerd's WebSocket message limit (X-O3)
		streamOpenTimeout:             10 * time.Second,
		maxSessionsPerKeyset:          4,
		maxCosignedUnverifiedPerRelay: 8,
		maxCosignedUnverifiedSessions: 4*256 + 64,
		maxUnverifiedPerKeyset:        2,
		maxUnverifiedPerRelay:         2,
		maxUnverifiedSessions:         64,
		maxSessions:                   4*256 + 64,
		maxStreamsPerSession:          512,
		unverifiedTTL:                 60 * time.Second,
		attachHandshakeTimeout:        5 * time.Second,
		attachHandshakeGrace:          time.Second,
		maxTunnelsPerRelay:            16,
		maxAuthTunnelsPerRelay:        8,
		maxPublicTunnelsPerRelay:      8,
		maxTunnels:                    256,
		maxAuthTunnels:                128,
		maxPublicTunnels:              128,
		tunnelHandshakeTimeout:        5 * time.Second,
		tunnelHandshakeGrace:          time.Second,
		tunnelIdleTimeout:             30 * time.Second,
		publicTunnelMaxLifetime:       2 * time.Minute,
		authTunnelMaxLifetime:         5 * time.Minute,
		lane:                          "10.231.12.2:443",
		sessionsPerEntry:              2, // R2
		stagger:                       5 * time.Second,
		jitter:                        time.Second,
		backoffMin:                    time.Second,
		backoffMax:                    30 * time.Second,
		backoffReset:                  60 * time.Second,
		dialTimeout:                   10 * time.Second,
		entryAddrs:                    map[string]string{},
	}
}

// parseConfig reads args, then fills every flag not given from the environment.
func parseConfig(args []string, getenv func(string) string) (config, error) {
	cfg := defaultConfig()
	fs := flag.NewFlagSet("gray-peerlink", flag.ContinueOnError)
	fs.StringVar(&cfg.role, "role", "", "entry, vm or front")
	fs.StringVar(&cfg.socket, "socket", "", "the unix socket: CONNECT, attach and tunnel (entry); the entry table and attest mode (vm)")
	fs.DurationVar(&cfg.keepAliveInterval, "keepalive-interval", cfg.keepAliveInterval, "ping interval on each session")
	fs.DurationVar(&cfg.pingTimeout, "ping-timeout", cfg.pingTimeout, "a session with no ping answered for this long is closed")
	fs.DurationVar(&cfg.writeTimeout, "write-timeout", cfg.writeTimeout, "yamux ConnectionWriteTimeout")
	fs.UintVar(&cfg.maxStreamWindow, "max-stream-window", cfg.maxStreamWindow, "yamux MaxStreamWindowSize in bytes")
	fs.IntVar(&cfg.acceptBacklog, "accept-backlog", cfg.acceptBacklog, "streams a session may have opening at once; above it the VM refuses")
	fs.IntVar(&cfg.maxMessage, "max-message", cfg.maxMessage, "largest WebSocket message, both ways")
	fs.DurationVar(&cfg.streamOpenTimeout, "stream-open-timeout", cfg.streamOpenTimeout, "how long the entry waits for the VM to accept a stream")
	fs.IntVar(&cfg.maxSessionsPerKeyset, "max-sessions-per-keyset", cfg.maxSessionsPerKeyset, "entry: reserved pinned sessions per attested (relay, keyset)")
	fs.IntVar(&cfg.maxCosignedUnverifiedPerRelay, "max-cosigned-unverified-per-relay", cfg.maxCosignedUnverifiedPerRelay, "entry: co-signed unverified sessions per relay across all keysets")
	fs.IntVar(&cfg.maxCosignedUnverifiedSessions, "max-cosigned-unverified-sessions", cfg.maxCosignedUnverifiedSessions, "entry: total co-signed unverified sessions across all relays (isolated from pinned sessions)")
	fs.IntVar(&cfg.maxUnverifiedPerKeyset, "max-unverified-per-keyset", cfg.maxUnverifiedPerKeyset, "entry: cold-start unverified sessions per (relay, keyset)")
	fs.IntVar(&cfg.maxUnverifiedPerRelay, "max-unverified-per-relay", cfg.maxUnverifiedPerRelay, "entry: cold-start unverified sessions per relay")
	fs.IntVar(&cfg.maxUnverifiedSessions, "max-unverified-sessions", cfg.maxUnverifiedSessions, "entry: total cold-start unverified sessions across all relays (isolated from pinned sessions)")
	fs.IntVar(&cfg.maxSessions, "max-sessions", cfg.maxSessions, "entry: pinned sessions in all")
	fs.IntVar(&cfg.maxStreamsPerSession, "max-streams-per-session", cfg.maxStreamsPerSession, "entry: concurrent streams per session")
	fs.DurationVar(&cfg.unverifiedTTL, "unverified-ttl", cfg.unverifiedTTL, "entry: an unverified session not promoted in this time is closed")
	fs.DurationVar(&cfg.attachHandshakeTimeout, "attach-handshake-timeout", cfg.attachHandshakeTimeout, "entry: an unverified attach must answer yamux ping within this time")
	fs.DurationVar(&cfg.attachHandshakeGrace, "attach-handshake-grace", cfg.attachHandshakeGrace, "entry: a stalled unhandshaken attach older than this may be preempted when full")
	fs.IntVar(&cfg.maxTunnelsPerRelay, "max-tunnels-per-relay", cfg.maxTunnelsPerRelay, "entry: open tunnels per relay in total (and when unsplit)")
	fs.IntVar(&cfg.maxAuthTunnelsPerRelay, "max-auth-tunnels-per-relay", cfg.maxAuthTunnelsPerRelay, "entry: reserved authenticated-ticket tunnels per relay")
	fs.IntVar(&cfg.maxPublicTunnelsPerRelay, "max-public-tunnels-per-relay", cfg.maxPublicTunnelsPerRelay, "entry: bounded public/legacy tunnels per relay when split")
	fs.IntVar(&cfg.maxTunnels, "max-tunnels", cfg.maxTunnels, "entry: open tunnels in all")
	fs.IntVar(&cfg.maxAuthTunnels, "max-auth-tunnels", cfg.maxAuthTunnels, "entry: reserved authenticated-ticket tunnels across all relays")
	fs.IntVar(&cfg.maxPublicTunnels, "max-public-tunnels", cfg.maxPublicTunnels, "entry: bounded public/legacy tunnels across all relays when split")
	fs.DurationVar(&cfg.tunnelHandshakeTimeout, "tunnel-handshake-timeout", cfg.tunnelHandshakeTimeout, "entry: a tunnel must exchange initial bidirectional bytes within this time")
	fs.DurationVar(&cfg.tunnelHandshakeGrace, "tunnel-handshake-grace", cfg.tunnelHandshakeGrace, "entry: a silent zero-byte tunnel older than this may be preempted when full")
	fs.DurationVar(&cfg.tunnelIdleTimeout, "tunnel-idle-timeout", cfg.tunnelIdleTimeout, "entry: an active split-pool tunnel with no forwarded bytes for this long is closed")
	fs.DurationVar(&cfg.publicTunnelMaxLifetime, "public-tunnel-max-lifetime", cfg.publicTunnelMaxLifetime, "entry: hard lifetime cap for a public-pool tunnel")
	fs.DurationVar(&cfg.authTunnelMaxLifetime, "auth-tunnel-max-lifetime", cfg.authTunnelMaxLifetime, "entry: hard lifetime cap for an authenticated-ticket tunnel")
	fs.StringVar(&cfg.listen, "listen", "", "front: the <host>:<port> or *:<port> clients connect to")
	fs.StringVar(&cfg.to, "to", "", "front: the <host>:<port> of workerd")
	sets := fs.String("sets", "", "front: in place of -to, the comma-separated <host>:<port> of each entry of this machine")
	fs.BoolVar(&cfg.observe, "observe", false, "front: change nothing, and count the clients that end their side and still take the answer")
	fs.StringVar(&cfg.lane, "lane", cfg.lane, "vm: the lane's address every stream is piped to")
	fs.IntVar(&cfg.sessionsPerEntry, "sessions-per-entry", cfg.sessionsPerEntry, "vm: sessions kept to each entry")
	fs.DurationVar(&cfg.stagger, "stagger", cfg.stagger, "vm: delay between an entry's session dials")
	fs.DurationVar(&cfg.jitter, "jitter", cfg.jitter, "vm: random delay added before a redial")
	fs.DurationVar(&cfg.backoffMin, "backoff-min", cfg.backoffMin, "vm: first backoff after a failed dial")
	fs.DurationVar(&cfg.backoffMax, "backoff-max", cfg.backoffMax, "vm: largest backoff")
	fs.DurationVar(&cfg.backoffReset, "backoff-reset", cfg.backoffReset, "vm: a session that lived this long resets the backoff")
	fs.DurationVar(&cfg.dialTimeout, "dial-timeout", cfg.dialTimeout, "vm: TCP, TLS and the WebSocket upgrade of one session dial")
	entryAddrs := fs.String("entry-addrs", "", "vm: comma-separated <entry name>=<host or IP>:<port>; an entry not listed is dialed as <name>:443")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() != 0 {
		return cfg, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		if given[f.Name] || envErr != nil {
			return
		}
		name := "PEERLINK_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value := getenv(name); value != "" {
			if err := f.Value.Set(value); err != nil {
				envErr = fmt.Errorf("%s: %w", name, err)
			}
		}
	})
	if envErr != nil {
		return cfg, envErr
	}
	if *sets != "" {
		cfg.sets = strings.Split(*sets, ",")
	}
	addrs, err := parseEntryAddrs(*entryAddrs)
	if err != nil {
		return cfg, err
	}
	cfg.entryAddrs = addrs
	return cfg, cfg.validate()
}

// parseEntryAddrs reads -entry-addrs: `lane.usefallback.com=203.0.113.7:8443,lane-staging.usefallback.com=...`.
func parseEntryAddrs(value string) (map[string]string, error) {
	addrs := map[string]string{}
	if strings.TrimSpace(value) == "" {
		return addrs, nil
	}
	for _, item := range strings.Split(value, ",") {
		name, addr, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok || !validEntryName(name) {
			return nil, fmt.Errorf("entry-addrs: %q is not <entry name>=<host>:<port>", item)
		}
		if !validDialAddr(addr) {
			return nil, fmt.Errorf("entry-addrs: %q is not a host or IP with a port", addr)
		}
		if _, dup := addrs[name]; dup {
			return nil, fmt.Errorf("entry-addrs: %q twice", name)
		}
		addrs[name] = addr
	}
	return addrs, nil
}

// validDialAddr reports whether addr is <DNS name or IP>:<port> (-entry-addrs, a table row's addr, attest's addr).
func validDialAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	return err == nil && host != "" && validPort(port) && (net.ParseIP(host) != nil || validEntryName(host))
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 || port[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func (c config) validate() error {
	if c.role == "front" {
		if (c.to == "") == (len(c.sets) == 0) {
			return errors.New("the front takes -to or -sets")
		}
		targets := []struct{ name, addr string }{{"listen", c.listen}}
		if c.to != "" {
			targets = append(targets, struct{ name, addr string }{"to", c.to})
		}
		seen := map[string]bool{}
		for _, set := range c.sets {
			if seen[set] {
				return errors.New("sets names one entry twice")
			}
			seen[set] = true
			targets = append(targets, struct{ name, addr string }{"sets", set})
		}
		for _, a := range targets {
			host, port, err := net.SplitHostPort(a.addr)
			if err != nil || host == "" || !validPort(port) || (host == "*" && a.name != "listen") {
				return fmt.Errorf("%s must be <host>:<port>", a.name)
			}
		}
		return nil
	}
	if c.role != "entry" && c.role != "vm" {
		return errors.New("role must be entry, vm or front")
	}
	if c.listen != "" || c.to != "" || len(c.sets) != 0 || c.observe {
		return errors.New("listen, to, sets and observe are front settings")
	}
	// macOS limits a unix socket path to 103 bytes, Linux to 107; take the smaller.
	if !filepath.IsAbs(c.socket) || filepath.Clean(c.socket) != c.socket || len(c.socket) > 103 {
		return errors.New("socket must be a clean absolute path of at most 103 bytes")
	}
	type bound struct {
		name     string
		value    time.Duration
		min, max time.Duration
	}
	for _, b := range []bound{
		{"keepalive-interval", c.keepAliveInterval, time.Second, 19 * time.Second}, // below Spectrum's 20 s (G8)
		{"ping-timeout", c.pingTimeout, c.keepAliveInterval, 5 * time.Minute},
		{"write-timeout", c.writeTimeout, time.Second, time.Minute},
		{"stream-open-timeout", c.streamOpenTimeout, 100 * time.Millisecond, time.Minute},
		{"unverified-ttl", c.unverifiedTTL, time.Second, 10 * time.Minute},
		{"attach-handshake-timeout", c.attachHandshakeTimeout, 50 * time.Millisecond, time.Minute},
		{"attach-handshake-grace", c.attachHandshakeGrace, 10 * time.Millisecond, c.attachHandshakeTimeout},
		{"tunnel-handshake-timeout", c.tunnelHandshakeTimeout, 50 * time.Millisecond, time.Minute},
		{"tunnel-handshake-grace", c.tunnelHandshakeGrace, 10 * time.Millisecond, c.tunnelHandshakeTimeout},
		{"tunnel-idle-timeout", c.tunnelIdleTimeout, 50 * time.Millisecond, 10 * time.Minute},
		{"public-tunnel-max-lifetime", c.publicTunnelMaxLifetime, c.tunnelIdleTimeout, time.Hour},
		{"auth-tunnel-max-lifetime", c.authTunnelMaxLifetime, c.tunnelIdleTimeout, time.Hour},
		{"stagger", c.stagger, 0, time.Minute},
		{"jitter", c.jitter, 0, time.Minute},
		{"backoff-min", c.backoffMin, 10 * time.Millisecond, time.Minute},
		{"backoff-max", c.backoffMax, c.backoffMin, 10 * time.Minute},
		{"backoff-reset", c.backoffReset, time.Second, time.Hour},
		{"dial-timeout", c.dialTimeout, 100 * time.Millisecond, 2 * time.Minute},
	} {
		if b.value < b.min || b.value > b.max {
			return fmt.Errorf("%s must be between %s and %s", b.name, b.min, b.max)
		}
	}
	if c.pingTimeout <= c.keepAliveInterval {
		return errors.New("ping-timeout must be greater than keepalive-interval")
	}
	type count struct {
		name     string
		value    int
		min, max int
	}
	for _, n := range []count{
		{"max-stream-window", int(min(c.maxStreamWindow, 1<<31)), 256 << 10, 16 << 20}, // yamux's initial window is 256 KiB
		{"accept-backlog", c.acceptBacklog, 1, 4096},
		{"max-message", c.maxMessage, 1 << 10, 1 << 20},
		{"max-sessions-per-keyset", c.maxSessionsPerKeyset, 1, 64},
		{"max-cosigned-unverified-per-relay", c.maxCosignedUnverifiedPerRelay, 1, 64},
		{"max-cosigned-unverified-sessions", c.maxCosignedUnverifiedSessions, 1, 1 << 16},
		{"max-unverified-per-keyset", c.maxUnverifiedPerKeyset, 1, 64},
		{"max-unverified-per-relay", c.maxUnverifiedPerRelay, 1, 64},
		{"max-unverified-sessions", c.maxUnverifiedSessions, 1, 1 << 12},
		{"max-sessions", c.maxSessions, 1, 1 << 16},
		{"max-streams-per-session", c.maxStreamsPerSession, 1, 1 << 16},
		{"max-tunnels-per-relay", c.maxTunnelsPerRelay, 1, 1024},
		{"max-auth-tunnels-per-relay", c.maxAuthTunnelsPerRelay, 1, 1024},
		{"max-public-tunnels-per-relay", c.maxPublicTunnelsPerRelay, 1, 1024},
		{"max-tunnels", c.maxTunnels, 1, 1 << 16},
		{"max-auth-tunnels", c.maxAuthTunnels, 1, 1 << 16},
		{"max-public-tunnels", c.maxPublicTunnels, 1, 1 << 16},
		{"sessions-per-entry", c.sessionsPerEntry, 1, 8},
	} {
		if n.value < n.min || n.value > n.max {
			return fmt.Errorf("%s must be between %d and %d", n.name, n.min, n.max)
		}
	}
	if c.maxAuthTunnelsPerRelay+c.maxPublicTunnelsPerRelay > c.maxTunnelsPerRelay {
		return fmt.Errorf("max-auth-tunnels-per-relay (%d) + max-public-tunnels-per-relay (%d) exceeds max-tunnels-per-relay (%d)",
			c.maxAuthTunnelsPerRelay, c.maxPublicTunnelsPerRelay, c.maxTunnelsPerRelay)
	}
	if c.maxAuthTunnels+c.maxPublicTunnels > c.maxTunnels {
		return fmt.Errorf("max-auth-tunnels (%d) + max-public-tunnels (%d) exceeds max-tunnels (%d)",
			c.maxAuthTunnels, c.maxPublicTunnels, c.maxTunnels)
	}
	if host, port, err := net.SplitHostPort(c.lane); err != nil || host == "" || !validPort(port) {
		return errors.New("lane must be <host>:<port>")
	}
	if c.role == "entry" && len(c.entryAddrs) != 0 {
		return errors.New("entry-addrs is a vm setting")
	}
	return nil
}

func loadConfig() (config, error) { return parseConfig(os.Args[1:], os.Getenv) }
