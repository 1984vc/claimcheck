package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"claimcheck/internal/crypto"
	"claimcheck/internal/relay"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
	"claimcheck/internal/vault"
	"claimcheck/internal/version"
	"claimcheck/web"
)

func envString(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

func envIntOr(name string, fallback int) int {
	raw := envString(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return fallback
	}
	return v
}

func runKeygen(args []string) {
	id := "k" + strconv.FormatInt(time.Now().Unix(), 10)
	for i := 0; i < len(args); i++ {
		if args[i] == "--id" && i+1 < len(args) {
			id = args[i+1]
		} else if strings.HasPrefix(args[i], "--id=") {
			id = strings.TrimPrefix(args[i], "--id=")
		}
	}
	key, err := crypto.GenerateKeyConfig(id)
	if err != nil {
		log.Fatal(err)
	}
	out, _ := json.Marshal(key)
	os.Stdout.Write(append(out, '\n'))
}

func main() {
	log.SetOutput(os.Stdout)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version.Display())
			return
		case "keygen":
			runKeygen(os.Args[2:])
			return
		}
	}

	role := strings.ToLower(envString("CLAIMCHECK_ROLE"))
	if role == "" {
		role = strings.ToLower(envString("VAULT_ROLE"))
	}
	if role == "" {
		if envString("DATABASE_URL") == "" && envString("VAULT_URL") != "" && envString("VAULT_RELAY_TOKEN") != "" {
			role = "relay"
		} else {
			role = "vault"
		}
	}
	port := envIntOr("PORT", 8080)
	host := envString("HOST")
	if host == "" {
		if role == "vault" {
			host = "127.0.0.1"
		} else {
			host = "0.0.0.0"
		}
	}
	if port < 1 || port > 65535 {
		log.Println("PORT must be an integer between 1 and 65535")
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var handler http.Handler
	var cleanup func()
	switch role {
	case "vault", "combined":
		cfg := vault.LoadConfig()
		if cfg.Role == "" {
			cfg.Role = role
		}
		if cfg.AllowInsecureDevAuth {
			log.Printf("[claimcheck] WARNING: ALLOW_INSECURE_DEV_AUTH is enabled; development auth headers are accepted without Cloudflare Access")
			if !isLoopbackHost(host) {
				log.Printf("[claimcheck] WARNING: development auth is enabled while listening on non-loopback host %q", host)
			}
		}
		dbURL := envString("DATABASE_URL")
		if dbURL == "" {
			log.Println("DATABASE_URL is required for the vault role")
			os.Exit(1)
		}
		st, err := store.Open(ctx, dbURL)
		if err != nil {
			log.Printf("database open failed: %v", err)
			os.Exit(1)
		}
		app := vault.NewApp(cfg, st, web.Dist())
		app.Start(ctx)
		cleanup = st.Close
		if role == "combined" {
			rcfg, err := relayConfigFromEnv(port, host)
			if err != nil {
				log.Printf("relay config failed: %v", err)
				cleanup()
				os.Exit(1)
			}
			relayServer := relay.NewRelayServer(rcfg)
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				if strings.HasPrefix(p, "/v1/http/") || strings.HasPrefix(p, "/v1/sql/") || strings.HasPrefix(p, "/v1/pg/") {
					relayServer.ServeHTTP(w, r)
					return
				}
				app.ServeHTTP(w, r)
			})
		} else {
			handler = app
		}
	case "relay", "proxy":
		cfg, err := relayConfigFromEnv(port, host)
		if err != nil {
			log.Println(err)
			os.Exit(1)
		}
		relayServer := relay.NewRelayServer(cfg)
		handler = relayServer
		cleanup = func() { relayServer.CloseAll() }
	default:
		log.Printf("unsupported CLAIMCHECK_ROLE %q", role)
		os.Exit(1)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("listen failed addr=%s error=%v", addr, err)
		if cleanup != nil {
			cleanup()
		}
		os.Exit(1)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	if role == "relay" || role == "proxy" {
		log.Printf("[relay] listening on %s:%d; vault=%s; version=%s commit=%s", host, port, strings.TrimRight(envString("VAULT_URL"), "/"), version.Version, version.Commit)
	} else {
		log.Printf("[claimcheck] role=%s listening on %s:%d; version=%s commit=%s", role, host, port, version.Version, version.Commit)
	}

	serveErr := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
			return
		}
		serveErr <- nil
	}()

	stopTunnel := func() {}
	var tunnelErr <-chan error
	tunnelToken := envString("CLOUDFLARE_TUNNEL_TOKEN")
	if role == "vault" && tunnelToken != "" && envString("DISABLE_TUNNEL") != "1" {
		cfPath := envString("CLOUDFLARED_PATH")
		if cfPath == "" {
			cfPath = "cloudflared"
		}
		cmd := exec.Command(cfPath, "tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:20241", "run")
		cmd.Env = append(os.Environ(), "TUNNEL_TOKEN="+tunnelToken)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			log.Printf("cloudflared start failed: %v", err)
			if cleanup != nil {
				cleanup()
			}
			os.Exit(1)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		tunnelErr = done
		stopTunnel = func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
		}
		log.Printf("[tunnel] started cloudflared pid=%d", cmd.Process.Pid)
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-signals:
		stopTunnel()
		cancel()
		if cleanup != nil {
			cleanup()
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = server.Shutdown(shutdownCtx)
		shutdownCancel()
		os.Exit(0)
	case err := <-tunnelErr:
		log.Printf("[tunnel] cloudflared exited: %v", err)
		stopTunnel()
		cancel()
		if cleanup != nil {
			cleanup()
		}
		os.Exit(1)
	case err := <-serveErr:
		stopTunnel()
		cancel()
		if cleanup != nil {
			cleanup()
		}
		if err != nil {
			log.Printf("[claimcheck] server failed: %v", err)
			os.Exit(1)
		}
	}
}

func relayConfigFromEnv(port int, host string) (relay.Config, error) {
	vaultURL := strings.TrimRight(envString("VAULT_URL"), "/")
	relayToken := envString("VAULT_RELAY_TOKEN")
	if vaultURL == "" {
		return relay.Config{}, errors.New("VAULT_URL is required (for example https://claimcheck.1984vc.com)")
	}
	if relayToken == "" {
		return relay.Config{}, errors.New("VAULT_RELAY_TOKEN is required")
	}
	return relay.Config{
		VaultURL:       vaultURL,
		RelayToken:     relayToken,
		Port:           port,
		Host:           host,
		RecheckMS:      envIntOr("PG_TUNNEL_RECHECK_MS", 30000),
		IdleMS:         envIntOr("PG_TUNNEL_IDLE_MS", 15*60*1000),
		PingMS:         envIntOr("PG_TUNNEL_PING_MS", 25000),
		PongMS:         envIntOr("PG_TUNNEL_PONG_MS", 15000),
		HandshakeMS:    envIntOr("PG_TUNNEL_HANDSHAKE_MS", 12000),
		AuthTimeoutMS:  envIntOr("PG_TUNNEL_AUTH_MS", 5000),
		MaxTunnels:     envIntOr("RELAY_MAX_TUNNELS", 500),
		TrustedProxies: shared.ParseTrustedProxies(envString("TRUSTED_PROXIES")),
	}, nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}
