package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func envString(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

func envInt(name string) (int, bool) {
	raw := envString(name)
	if raw == "" {
		return 0, false
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func envIntOr(name string, fallback int) int {
	if value, ok := envInt(name); ok {
		return value
	}
	return fallback
}

func main() {
	log.SetOutput(os.Stdout)

	vaultURL := strings.TrimRight(envString("VAULT_URL"), "/")
	relayToken := envString("VAULT_RELAY_TOKEN")
	port := envIntOr("PORT", 8080)
	host := envString("HOST")
	if host == "" {
		host = "0.0.0.0"
	}
	if vaultURL == "" {
		log.Println("VAULT_URL is required (for example https://grant.example.com)")
		os.Exit(1)
	}
	if relayToken == "" {
		log.Println("VAULT_RELAY_TOKEN is required")
		os.Exit(1)
	}
	if port < 1 || port > 65535 {
		log.Println("PORT must be an integer between 1 and 65535")
		os.Exit(1)
	}

	cfg := Config{
		VaultURL:      vaultURL,
		RelayToken:    relayToken,
		Port:          port,
		Host:          host,
		RecheckMS:     envIntOr("PG_TUNNEL_RECHECK_MS", 30000),
		IdleMS:        envIntOr("PG_TUNNEL_IDLE_MS", 15*60*1000),
		PingMS:        envIntOr("PG_TUNNEL_PING_MS", 25000),
		PongMS:        envIntOr("PG_TUNNEL_PONG_MS", 15000),
		HandshakeMS:   envIntOr("PG_TUNNEL_HANDSHAKE_MS", 12000),
		AuthTimeoutMS: envIntOr("PG_TUNNEL_AUTH_MS", 5000),
	}

	handler := NewRelayServer(cfg)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("listen failed addr=%s error=%v", addr, err)
		os.Exit(1)
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("[relay] listening on %s:%d; vault=%s", host, port, vaultURL)

	serveErr := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-signals:
		handler.hub.CloseAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = server.Shutdown(shutdownCtx)
		cancel()
		os.Exit(0)
	case err := <-serveErr:
		if err != nil {
			log.Printf("[relay] server failed error=%v", err)
			os.Exit(1)
		}
	}
}
