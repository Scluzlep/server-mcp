package audit

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry represents a single audited MCP or Web UI operation.
type Entry struct {
	Timestamp  string `json:"ts"`
	Actor      string `json:"actor"`
	ActorKind  string `json:"actor_kind"`
	Tool       string `json:"tool"`
	Node       string `json:"node,omitempty"`
	Route      string `json:"route,omitempty"`
	Summary    string `json:"summary,omitempty"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// Logger writes JSONL audit entries to a file or falls back to slog.
type Logger struct {
	mu       sync.Mutex
	filePath string
}

// NewLogger creates an audit logger. If filePath is non-empty, its parent directory is created.
func NewLogger(filePath string) (*Logger, error) {
	if filePath != "" {
		dir := filepath.Dir(filePath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create audit log dir %q: %w", dir, err)
			}
		}
	}
	return &Logger{filePath: filePath}, nil
}

// Log writes an audit entry synchronously.
func (l *Logger) Log(entry Entry) {
	if l == nil {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

	if l.filePath == "" {
		slog.Info("audit",
			"actor", entry.Actor,
			"actor_kind", entry.ActorKind,
			"tool", entry.Tool,
			"node", entry.Node,
			"route", entry.Route,
			"summary", entry.Summary,
			"exit_code", entry.ExitCode,
			"duration_ms", entry.DurationMs,
			"error", entry.Error,
		)
		return
	}

	line, err := json.Marshal(entry)
	if err != nil {
		slog.Error("marshal audit entry", "err", err)
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		slog.Error("open audit log", "path", l.filePath, "err", err)
		return
	}
	defer f.Close()

	_, _ = f.Write(append(line, '\n'))
}
