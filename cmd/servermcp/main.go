package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Scluzlep/server-mcp/internal/audit"
	"github.com/Scluzlep/server-mcp/internal/auth"
	"github.com/Scluzlep/server-mcp/internal/config"
	"github.com/Scluzlep/server-mcp/internal/mcpserver"
	"github.com/Scluzlep/server-mcp/internal/sshx"
	"github.com/Scluzlep/server-mcp/internal/store"
	"github.com/Scluzlep/server-mcp/internal/web"
)

var version = "dev"

func main() {
	envFile := flag.String("env-file", "", "Optional path to .env file")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := config.Load(*envFile)
	if err != nil {
		slog.Error("load config failed", "err", err)
		os.Exit(1)
	}

	st, err := store.Load(cfg.NodesFile, cfg.NodesJSON)
	if err != nil {
		slog.Error("load nodes store failed", "err", err)
		os.Exit(1)
	}

	aud, err := audit.NewLogger(cfg.AuditLogFile)
	if err != nil {
		slog.Error("init audit logger failed", "err", err)
		os.Exit(1)
	}

	verifier := auth.NewVerifier(auth.Options{
		TeamDomain:         cfg.TeamDomain,
		PolicyAUD:          cfg.PolicyAUD,
		AccessLocalDev:     cfg.AccessLocalDev,
		AllowServiceTokens: cfg.AccessAllowServiceTokens,
		BearerToken:        cfg.MCPBearerToken,
	})
	defer verifier.Close()

	runner := &sshx.Runner{
		SSHControlDir:      cfg.SSHControlDir,
		DefaultTimeout:     time.Duration(cfg.DefaultExecTimeoutSec) * time.Second,
		MaxOutputBytes:     cfg.MaxOutputBytes,
		AllowConfigMutable: cfg.AllowConfigMutations,
	}

	_, mcpHandler := mcpserver.New(version, cfg, st, runner, aud)
	uiHandler := web.NewHandler(cfg, st, runner, aud, verifier)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/mcp/", mcpHandler)
	uiHandler.Register(mux)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           verifier.Middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		slog.Info("servermcp listening",
			"addr", cfg.ListenAddr,
			"auth", verifier.AuthSummary(),
			"nodes_file", cfg.NodesFile,
			"nodes_count", len(st.List()),
		)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("http server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down servermcp")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}
