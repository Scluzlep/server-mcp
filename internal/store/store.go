package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	ModeLocal    = "local"
	ModeSSH      = "ssh"
	maxJumpDepth = 5
)

var (
	idRegex        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	sshOptionRegex = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*=[^\r\n]+$`)

	dangerousSSHOptionKeys = map[string]struct{}{
		"proxycommand":       {},
		"localcommand":       {},
		"permitlocalcommand": {},
		"remotecommand":      {},
		"match":              {},
		"include":            {},
		"knownhostscommand":  {},
	}
)

// Node describes a managed machine (either the local host or an SSH target).
type Node struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Mode            string   `json:"mode"`
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	User            string   `json:"user,omitempty"`
	IdentityFile    string   `json:"identity_file,omitempty"`
	JumpHost        string   `json:"jump_host,omitempty"`
	ExtraSSHOptions []string `json:"extra_ssh_options,omitempty"`
	Shell           string   `json:"shell,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	Services        []string `json:"services,omitempty"`
	Notes           string   `json:"notes,omitempty"`
}

// Store manages the persistent JSON node inventory with thread-safe atomic writes.
type Store struct {
	mu       sync.RWMutex
	filePath string
	nodes    map[string]Node
}

// Load initializes a Store from filePath. If filePath does not exist and seedJSON is non-empty,
// it parses seedJSON and persists it cleanly to filePath.
func Load(filePath string, seedJSON string) (*Store, error) {
	s := &Store{
		filePath: filePath,
		nodes:    make(map[string]Node),
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read nodes file %q: %w", filePath, err)
		}
		if strings.TrimSpace(seedJSON) != "" {
			if err := s.loadFromBytes([]byte(seedJSON)); err != nil {
				return nil, fmt.Errorf("parse NODES_JSON seed: %w", err)
			}
			if err := s.saveLocked(); err != nil {
				return nil, fmt.Errorf("persist seeded nodes file: %w", err)
			}
			return s, nil
		}
		return s, nil
	}

	if strings.TrimSpace(string(data)) == "" {
		return s, nil
	}
	if err := s.loadFromBytes(data); err != nil {
		return nil, fmt.Errorf("parse nodes file %q: %w", filePath, err)
	}
	return s, nil
}

func (s *Store) loadFromBytes(data []byte) error {
	var list []Node
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	loaded := make(map[string]Node, len(list))
	for _, n := range list {
		norm, err := normalizeNode(n)
		if err != nil {
			return fmt.Errorf("node %q: %w", n.ID, err)
		}
		if _, dup := loaded[norm.ID]; dup {
			return fmt.Errorf("duplicate node id %q", norm.ID)
		}
		loaded[norm.ID] = norm
	}
	s.nodes = loaded
	// Validate jump chains after all nodes are loaded.
	for id := range s.nodes {
		if _, _, err := s.resolveJumpChainLocked(id, ""); err != nil {
			return fmt.Errorf("node %q jump_host: %w", id, err)
		}
	}
	return nil
}

// List returns all nodes sorted by ID.
func (s *Store) List() []Node {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// Get retrieves a node by ID.
func (s *Store) Get(id string) (Node, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n, ok := s.nodes[id]
	if !ok {
		return Node{}, false
	}
	return cloneNode(n), true
}

// Upsert validates, stores, and atomically persists a node.
func (s *Store) Upsert(n Node) (Node, error) {
	norm, err := normalizeNode(n)
	if err != nil {
		return Node{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.nodes[norm.ID]
	s.nodes[norm.ID] = norm

	if norm.JumpHost != "" {
		if _, _, err := s.resolveJumpChainLocked(norm.ID, ""); err != nil {
			if existed {
				s.nodes[norm.ID] = prev
			} else {
				delete(s.nodes, norm.ID)
			}
			return Node{}, err
		}
	}
	// Also validate any existing node that might depend on this node if mode changed to local.
	for id, other := range s.nodes {
		if other.JumpHost == norm.ID {
			if _, _, err := s.resolveJumpChainLocked(id, ""); err != nil {
				if existed {
					s.nodes[norm.ID] = prev
				} else {
					delete(s.nodes, norm.ID)
				}
				return Node{}, fmt.Errorf("breaks jump_host on %q: %w", id, err)
			}
		}
	}

	if err := s.saveLocked(); err != nil {
		if existed {
			s.nodes[norm.ID] = prev
		} else {
			delete(s.nodes, norm.ID)
		}
		return Node{}, err
	}
	return cloneNode(norm), nil
}

// Remove deletes a node. If other nodes reference it via JumpHost, an error is returned unless force is true.
func (s *Store) Remove(id string, force bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev, ok := s.nodes[id]
	if !ok {
		return fmt.Errorf("node %q not found", id)
	}

	var dependents []string
	for otherID, n := range s.nodes {
		if otherID != id && n.JumpHost == id {
			dependents = append(dependents, otherID)
		}
	}
	sort.Strings(dependents)
	if len(dependents) > 0 && !force {
		return fmt.Errorf("node %q is referenced as jump_host by [%s]; pass force=true to clear their jump_host and delete", id, strings.Join(dependents, ", "))
	}

	prevCopies := make(map[string]Node, len(dependents))
	for _, depID := range dependents {
		dep := s.nodes[depID]
		prevCopies[depID] = dep
		dep.JumpHost = ""
		s.nodes[depID] = dep
	}
	delete(s.nodes, id)

	if err := s.saveLocked(); err != nil {
		s.nodes[id] = prev
		for depID, dep := range prevCopies {
			s.nodes[depID] = dep
		}
		return err
	}
	return nil
}

// ResolveJumpChain resolves the effective SSH ProxyJump hops and human-readable route label.
// via can be "", "default", "direct", "none", an existing node ID, or a validated user@host[:port] / host[:port] spec.
func (s *Store) ResolveJumpChain(nodeID string, via string) ([]string, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.resolveJumpChainLocked(nodeID, via)
}

func (s *Store) resolveJumpChainLocked(nodeID string, via string) ([]string, string, error) {
	n, ok := s.nodes[nodeID]
	if !ok {
		return nil, "", fmt.Errorf("node %q not found", nodeID)
	}
	if n.Mode == ModeLocal {
		return nil, "local", nil
	}

	via = strings.TrimSpace(via)
	if via == "direct" || via == "none" {
		return nil, "direct", nil
	}

	startJump := n.JumpHost
	if via != "" && via != "default" {
		startJump = via
	}
	if startJump == "" {
		return nil, "direct", nil
	}

	var hops []string
	var routeNames []string
	visited := map[string]bool{nodeID: true}
	cur := startJump

	for depth := 0; cur != ""; depth++ {
		if depth >= maxJumpDepth {
			return nil, "", fmt.Errorf("jump_host chain exceeds max depth %d", maxJumpDepth)
		}
		if visited[cur] {
			return nil, "", fmt.Errorf("jump_host cycle detected at %q", cur)
		}

		if target, exists := s.nodes[cur]; exists {
			if target.Mode != ModeSSH {
				return nil, "", fmt.Errorf("jump_host %q must have mode %q", cur, ModeSSH)
			}
			visited[cur] = true
			hops = append(hops, formatSSHHop(target))
			routeNames = append(routeNames, target.ID)
			cur = target.JumpHost
			continue
		}

		// Ad-hoc jump spec: user@host[:port] or host[:port]
		hopSpec, err := validateAdHocHop(cur)
		if err != nil {
			return nil, "", err
		}
		hops = append(hops, hopSpec)
		routeNames = append(routeNames, hopSpec)
		break
	}

	// OpenSSH -J takes comma-separated hops from nearest to farthest: -J hop1,hop2
	// Reverse collected chain so outermost jump comes first if nested (e.g. target -> jump1 -> jump2 => jump2,jump1).
	for i, j := 0, len(hops)-1; i < j; i, j = i+1, j-1 {
		hops[i], hops[j] = hops[j], hops[i]
		routeNames[i], routeNames[j] = routeNames[j], routeNames[i]
	}

	return hops, "via " + strings.Join(routeNames, " -> "), nil
}

func formatSSHHop(n Node) string {
	user := n.User
	if user == "" {
		user = "root"
	}
	host := n.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if n.Port > 0 && n.Port != 22 {
		return fmt.Sprintf("%s@%s:%d", user, host, n.Port)
	}
	return fmt.Sprintf("%s@%s", user, host)
}

func validateAdHocHop(raw string) (string, error) {
	if hasInvalidControlOrSpace(raw) {
		return "", fmt.Errorf("invalid jump_host %q: contains whitespace or control characters", raw)
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("invalid jump_host %q", raw)
	}
	// Split optional user@
	userPart := ""
	hostPort := raw
	if u, rest, ok := strings.Cut(raw, "@"); ok {
		if u == "" || strings.ContainsAny(u, "/\\:@") {
			return "", fmt.Errorf("invalid jump_host user in %q", raw)
		}
		userPart = u
		hostPort = rest
	}
	if hostPort == "" {
		return "", fmt.Errorf("invalid jump_host %q: missing host", raw)
	}
	// Validate optional :port (unless unbracketed IPv6)
	if strings.Count(hostPort, ":") == 1 || strings.HasPrefix(hostPort, "[") {
		if idx := strings.LastIndex(hostPort, ":"); idx > 0 {
			maybePort := hostPort[idx+1:]
			if !strings.Contains(maybePort, "]") {
				p, err := strconv.Atoi(maybePort)
				if err != nil || p < 1 || p > 65535 {
					return "", fmt.Errorf("invalid jump_host port in %q", raw)
				}
			}
		}
	}
	if userPart == "" {
		return hostPort, nil
	}
	return userPart + "@" + hostPort, nil
}

func normalizeNode(n Node) (Node, error) {
	n.ID = strings.TrimSpace(n.ID)
	n.Name = strings.TrimSpace(n.Name)
	n.Mode = strings.TrimSpace(strings.ToLower(n.Mode))
	n.Host = strings.TrimSpace(n.Host)
	n.User = strings.TrimSpace(n.User)
	n.IdentityFile = strings.TrimSpace(n.IdentityFile)
	n.JumpHost = strings.TrimSpace(n.JumpHost)
	n.Shell = strings.TrimSpace(n.Shell)
	n.Notes = strings.TrimSpace(n.Notes)

	if !idRegex.MatchString(n.ID) {
		return Node{}, fmt.Errorf("invalid id %q: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", n.ID)
	}
	if n.Name == "" {
		n.Name = n.ID
	}
	if n.Mode != ModeLocal && n.Mode != ModeSSH {
		return Node{}, fmt.Errorf("invalid mode %q: must be %q or %q", n.Mode, ModeLocal, ModeSSH)
	}
	if n.Mode == ModeSSH {
		if n.Host == "" || hasInvalidControlOrSpace(n.Host) || strings.HasPrefix(n.Host, "-") {
			return Node{}, fmt.Errorf("invalid host %q for ssh node", n.Host)
		}
		if n.Port == 0 {
			n.Port = 22
		}
		if n.Port < 1 || n.Port > 65535 {
			return Node{}, fmt.Errorf("invalid port %d: must be 1..65535", n.Port)
		}
		if n.User == "" {
			n.User = "root"
		}
		if hasInvalidControlOrSpace(n.User) || strings.HasPrefix(n.User, "-") {
			return Node{}, fmt.Errorf("invalid user %q", n.User)
		}
		if n.IdentityFile != "" && (hasInvalidControlOrSpace(n.IdentityFile) || strings.HasPrefix(n.IdentityFile, "-")) {
			return Node{}, fmt.Errorf("invalid identity_file %q", n.IdentityFile)
		}
		if n.JumpHost == n.ID {
			return Node{}, fmt.Errorf("node %q cannot jump through itself", n.ID)
		}
	} else {
		n.Host = ""
		n.Port = 0
		n.User = ""
		n.IdentityFile = ""
		n.JumpHost = ""
		n.ExtraSSHOptions = nil
	}

	if n.Shell == "" {
		n.Shell = "sh"
	}
	if hasInvalidControlOrSpace(n.Shell) || strings.ContainsAny(n.Shell, ";|&$`><") {
		return Node{}, fmt.Errorf("invalid shell %q", n.Shell)
	}

	for i, opt := range n.ExtraSSHOptions {
		opt = strings.TrimSpace(opt)
		if !sshOptionRegex.MatchString(opt) {
			return Node{}, fmt.Errorf("invalid ssh option %q: expected Key=Value", opt)
		}
		key, _, _ := strings.Cut(opt, "=")
		if _, banned := dangerousSSHOptionKeys[strings.ToLower(key)]; banned {
			return Node{}, fmt.Errorf("disallowed ssh option %q", key)
		}
		n.ExtraSSHOptions[i] = opt
	}

	n.Tags = cleanStringList(n.Tags)
	n.Services = cleanStringList(n.Services)
	return n, nil
}

func cleanStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func hasInvalidControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func cloneNode(n Node) Node {
	if n.ExtraSSHOptions != nil {
		n.ExtraSSHOptions = append([]string(nil), n.ExtraSSHOptions...)
	}
	if n.Tags != nil {
		n.Tags = append([]string(nil), n.Tags...)
	}
	if n.Services != nil {
		n.Services = append([]string(nil), n.Services...)
	}
	return n
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create nodes dir %q: %w", dir, err)
		}
	}

	list := make([]Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})

	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal nodes: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".nodes-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp nodes file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp nodes file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp nodes file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp nodes file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp nodes file: %w", err)
	}
	if err := os.Rename(tmpName, s.filePath); err != nil {
		return fmt.Errorf("rename temp nodes file: %w", err)
	}
	cleanup = false
	return nil
}
