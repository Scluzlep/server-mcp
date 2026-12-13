package sshx

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Scluzlep/server-mcp/internal/store"
)

func TestBuildSSHArgsWithJumpAndOptions(t *testing.T) {
	node := store.Node{
		ID:              "edge-1",
		Mode:            store.ModeSSH,
		Host:            "203.0.113.10",
		Port:            2222,
		User:            "deploy",
		IdentityFile:    "/etc/keys/id_ed25519",
		ExtraSSHOptions: []string{"HostKeyAlgorithms=+ssh-rsa"},
	}
	args := BuildSSHArgs(node, []string{"root@198.51.100.1", "ops@198.51.100.2:2200"}, "", "sh -c 'uname -a'")

	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-J root@198.51.100.1,ops@198.51.100.2:2200") {
		t.Fatalf("missing -J hop chain in args: %s", joined)
	}
	if !strings.Contains(joined, "-i /etc/keys/id_ed25519 -o IdentitiesOnly=yes") {
		t.Fatalf("missing identity file args: %s", joined)
	}
	if !strings.Contains(joined, "-p 2222") {
		t.Fatalf("missing port arg: %s", joined)
	}
	if !strings.Contains(joined, "-o HostKeyAlgorithms=+ssh-rsa") {
		t.Fatalf("missing extra ssh option: %s", joined)
	}
	if !slices.Contains(args, "deploy@203.0.113.10") {
		t.Fatalf("missing target user@host in args: %v", args)
	}
}

func TestLocalRunAndOutputTruncation(t *testing.T) {
	r := &Runner{
		DefaultTimeout: 5 * time.Second,
		MaxOutputBytes: 32,
	}
	node := store.Node{ID: "local", Mode: store.ModeLocal}

	res := r.Run(context.Background(), node, nil, "local", "echo 0123456789012345678901234567890123456789", "", 5*time.Second)
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", res.ExitCode, res.Error)
	}
	if !res.Truncated || len(res.Stdout) != 32 {
		t.Fatalf("expected truncated output of 32 bytes, got truncated=%v len=%d (%q)", res.Truncated, len(res.Stdout), res.Stdout)
	}
}
