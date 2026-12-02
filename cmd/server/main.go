package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pulse-relay/internal/api"
	"pulse-relay/internal/db"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/version"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	path := flag.String("db", "nodeloom.db", "SQLite database file")
	secureCookie := flag.Bool("secure-cookie", false, "mark session cookies Secure when using an HTTPS reverse proxy")
	showVersion := flag.Bool("version", false, "print the server version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Current())
		return
	}

	dbPath := resolveLegacyDBPath(*path)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *addr, dbPath, *secureCookie); err != nil {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func resolveLegacyDBPath(path string) string {
	if path != "/data/nodeloom.db" {
		return path
	}
	if _, err := os.Stat(path); err == nil {
		return path
	}
	if _, err := os.Stat("/data/pulserelay.db"); err == nil {
		return "/data/pulserelay.db"
	}
	return path
}

func run(ctx context.Context, address, path string, secureCookie bool) error {
	store, err := db.Open(path)
	if err != nil {
		return err
	}
	defer store.Close()
	totals, err := store.LoadTraffic(ctx)
	if err != nil {
		return fmt.Errorf("restore traffic totals: %w", err)
	}
	agents := hub.New(totals)
	router, err := api.NewRouter(ctx, store, agents, secureCookie)
	if err != nil {
		return fmt.Errorf("initialize API: %w", err)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler: router, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	slog.Info("panel listening", "address", listener.Addr())

	flushCtx, stopFlush := context.WithCancel(ctx)
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		agents.Run(flushCtx, store)
	}()

	var result error
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
	}
	agents.Close()
	stopFlush()
	<-flusherDone
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	saveCtx, cancelSave := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSave()
	return errors.Join(result, shutdownErr, agents.Flush(saveCtx, store))
}
