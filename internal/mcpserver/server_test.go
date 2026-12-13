package mcpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Scluzlep/server-mcp/internal/audit"
	"github.com/Scluzlep/server-mcp/internal/auth"
	"github.com/Scluzlep/server-mcp/internal/config"
	"github.com/Scluzlep/server-mcp/internal/sshx"
	"github.com/Scluzlep/server-mcp/internal/store"
)

func TestMCPStreamableHTTPEndpoints(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Load(filepath.Join(dir, "nodes.json"), `[
	  {"id":"local-host","name":"Local","mode":"local"},
	  {"id":"jump-cn","name":"Jump","mode":"ssh","host":"198.51.100.1"},
	  {"id":"edge-us","name":"Edge","mode":"ssh","host":"203.0.113.5","jump_host":"jump-cn"}
	]`)
	if err != nil {
		t.Fatalf("load store: %v", err)
	}
	aud, _ := audit.NewLogger("")
	runner := &sshx.Runner{DefaultTimeout: 10 * time.Second, MaxOutputBytes: 65536}
	cfg := config.Config{AllowConfigMutations: true}

	_, mcpHandler := New("test", cfg, st, runner, aud)
	verifier := auth.NewVerifier(auth.Options{AccessLocalDev: true})
	defer verifier.Close()

	srv := httptest.NewServer(verifier.Middleware(mcpHandler))
	defer srv.Close()

	callRPC := func(payload map[string]any) map[string]any {
		body, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(body))
		// Emulate forwarded public Host behind tunnel (requires DisableLocalhostProtection)
		req.Host = "127.0.0.1"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post /mcp: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	initRes := callRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "test-client", "version": "1.0"},
		},
	})
	if initRes["error"] != nil {
		t.Fatalf("initialize error: %v", initRes["error"])
	}

	toolsRes := callRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	resultMap := toolsRes["result"].(map[string]any)
	tools := resultMap["tools"].([]any)
	if len(tools) != 11 {
		t.Fatalf("expected 11 tools, got %d", len(tools))
	}

	listRes := callRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "node_list",
			"arguments": map[string]any{},
		},
	})
	callOut := listRes["result"].(map[string]any)
	structured := callOut["structuredContent"].(map[string]any)
	if int(structured["count"].(float64)) != 3 {
		t.Fatalf("expected 3 nodes in node_list, got %v", structured["count"])
	}
}
