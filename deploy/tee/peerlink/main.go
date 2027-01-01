// Command gray-peerlink carries the entry ↔ stack VM channel of docs/design/relay-outbound-only.md: WebSocket
// sessions the VM dials, yamux streams the entry opens. See README.md.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	logger := newPeerlinkSlog(os.Stderr, time.Now)
	cfg, err := loadConfig()
	if err != nil {
		logger.Error(peerlinkConfigErrorEvent, slog.String("error", sanitizePeerlinkError(err.Error())))
		os.Exit(2)
	}
	if err := run(cfg, logger); err != nil {
		logger.Error(peerlinkFatalEvent, slog.String("error", sanitizePeerlinkError(err.Error())))
		os.Exit(1)
	}
}

// listen opens the unix socket, removing a stale file a previous run left. Only the containers that share its
// volume reach it (§3.8); its mode lets their users connect.
func listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

func run(cfg config, logger *slog.Logger) error {
	if logger == nil {
		logger = newPeerlinkSlog(os.Stderr, time.Now)
	}
	if cfg.role == "front" {
		return runFront(cfg, logger)
	}
	var handler http.Handler
	switch cfg.role {
	case "entry":
		e := newEntry(cfg)
		e.logger = logger
		handler = e.handler()
	case "vm":
		v := newVM(cfg)
		v.logger = logger
		handler = v.handler()
	}
	l, err := listen(cfg.socket)
	if err != nil {
		return err
	}
	// No write timeout: CONNECT and the WebSocket routes hijack their connection and live as long as it does.
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          newPeerlinkHTTPServerErrorLog(os.Stderr, time.Now),
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		_ = server.Close()
	}()
	logger.Info(peerlinkListeningEvent, slog.String("role", cfg.role), slog.String("socket", cfg.socket))
	if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// runFront serves the front until a stop signal. The entrypoint sends one only after workerd exited, so a drain's
// answers reach their clients through it.
func runFront(cfg config, logger *slog.Logger) error {
	if len(cfg.sets) != 0 {
		return runFrontSets(cfg, logger)
	}
	l, err := net.Listen("tcp", listenAddr(cfg.listen))
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		_ = l.Close()
	}()
	logger.Info(peerlinkListeningEvent, slog.String("role", cfg.role), slog.String("listen", cfg.listen))
	if !cfg.observe {
		return serveFront(l, func(client *net.TCPConn) { front(client, cfg.to) }, logger)
	}
	counts := &frontCounts{}
	over, logged := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(logged)
		counts.logEvery(frontCountsEvery, logger, over)
	}()
	err = serveFront(l, func(client *net.TCPConn) { observe(client, cfg.to, counts) }, logger)
	close(over)
	<-logged
	return err
}

// runFrontSets serves the front before several entries until a stop signal (front_sets.go).
func runFrontSets(cfg config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// The first signal lets the connections there are end; a second ends the process.
	context.AfterFunc(ctx, stop)
	logger.Info(peerlinkListeningEvent, slog.String("role", cfg.role), slog.String("listen", cfg.listen), slog.Int("sets", len(cfg.sets)))
	open := func() (net.Listener, error) { return net.Listen("tcp", listenAddr(cfg.listen)) }
	sets := newFrontSets(cfg.sets, logger)
	if !cfg.observe {
		return sets.run(ctx, open, frontJoin)
	}
	counts := &frontCounts{}
	over, logged := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(logged)
		counts.logEvery(frontCountsEvery, logger, over)
	}()
	err := sets.run(ctx, open, func(client, lane *net.TCPConn) { observeJoin(client, lane, counts) })
	close(over)
	<-logged
	return err
}
