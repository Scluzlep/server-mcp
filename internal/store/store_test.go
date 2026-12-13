package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreCRUDAndJumpResolution(t *testing.T) {
	dir := t.TempDir()
	nodesPath := filepath.Join(dir, "nodes.json")

	seed := `[
	  {"id":"local-host","name":"Local","mode":"local"},
	  {"id":"jump-cn","name":"Jump","mode":"ssh","host":"198.51.100.1","user":"ops","port":2222},
	  {"id":"edge-us","name":"Edge","mode":"ssh","host":"203.0.113.5","jump_host":"jump-cn"}
	]`

	st, err := Load(nodesPath, seed)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if got := len(st.List()); got != 3 {
		t.Fatalf("expected 3 nodes, got %d", got)
	}

	// Reload from persisted file without seed.
	st2, err := Load(nodesPath, "")
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	hops, route, err := st2.ResolveJumpChain("edge-us", "")
	if err != nil {
		t.Fatalf("ResolveJumpChain failed: %v", err)
	}
	if len(hops) != 1 || hops[0] != "ops@198.51.100.1:2222" {
		t.Fatalf("unexpected hops: %v", hops)
	}
	if route != "via jump-cn" {
		t.Fatalf("unexpected route: %q", route)
	}

	// Direct override
	hops, route, err = st2.ResolveJumpChain("edge-us", "direct")
	if err != nil || len(hops) != 0 || route != "direct" {
		t.Fatalf("direct override failed: hops=%v route=%q err=%v", hops, route, err)
	}

	// Ad-hoc jump override
	hops, route, err = st2.ResolveJumpChain("edge-us", "relay@192.0.2.9:2200")
	if err != nil || len(hops) != 1 || hops[0] != "relay@192.0.2.9:2200" {
		t.Fatalf("ad-hoc override failed: hops=%v route=%q err=%v", hops, route, err)
	}

	// Reject deleting referenced jump host without force
	if err := st2.Remove("jump-cn", false); err == nil || !strings.Contains(err.Error(), "edge-us") {
		t.Fatalf("expected dependency error, got: %v", err)
	}

	// Force delete clears dependent jump_host
	if err := st2.Remove("jump-cn", true); err != nil {
		t.Fatalf("force Remove failed: %v", err)
	}
	edge, ok := st2.Get("edge-us")
	if !ok || edge.JumpHost != "" {
		t.Fatalf("expected edge-us jump_host cleared, got %+v", edge)
	}
}

func TestStoreRejectsCyclesAndDangerousSSHOptions(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(filepath.Join(dir, "nodes.json"), "")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if _, err := st.Upsert(Node{ID: "a", Mode: "ssh", Host: "192.0.2.10"}); err != nil {
		t.Fatalf("Upsert a failed: %v", err)
	}
	if _, err := st.Upsert(Node{ID: "b", Mode: "ssh", Host: "192.0.2.11", JumpHost: "a"}); err != nil {
		t.Fatalf("Upsert b failed: %v", err)
	}
	// Cycle a -> b -> a
	if _, err := st.Upsert(Node{ID: "a", Mode: "ssh", Host: "192.0.2.10", JumpHost: "b"}); err == nil {
		t.Fatalf("expected cycle error, got nil")
	}
	// Dangerous SSH option
	if _, err := st.Upsert(Node{
		ID:              "c",
		Mode:            "ssh",
		Host:            "192.0.2.12",
		ExtraSSHOptions: []string{"ProxyCommand=nc %h %p"},
	}); err == nil {
		t.Fatalf("expected ProxyCommand rejection, got nil")
	}
	// Valid SSH option
	if _, err := st.Upsert(Node{
		ID:              "c",
		Mode:            "ssh",
		Host:            "192.0.2.12",
		ExtraSSHOptions: []string{"HostKeyAlgorithms=+ssh-rsa"},
	}); err != nil {
		t.Fatalf("valid extra option rejected: %v", err)
	}
}
