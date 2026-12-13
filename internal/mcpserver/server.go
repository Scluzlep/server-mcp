package mcpserver

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Scluzlep/server-mcp/internal/audit"
	"github.com/Scluzlep/server-mcp/internal/auth"
	"github.com/Scluzlep/server-mcp/internal/config"
	"github.com/Scluzlep/server-mcp/internal/sshx"
	"github.com/Scluzlep/server-mcp/internal/store"
)

func boolPtr(v bool) *bool { return &v }

// New creates the configured MCP server and returns its Streamable HTTP handler.
func New(version string, cfg config.Config, st *store.Store, runner *sshx.Runner, aud *audit.Logger) (*mcp.Server, http.Handler) {
	if strings.TrimSpace(version) == "" {
		version = "dev"
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "servermcp",
		Title:   "Server Fleet MCP",
		Version: version,
	}, nil)

	registerTools(srv, cfg, st, runner, aud)

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return srv
	}, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		JSONResponse:               true,
		DisableLocalhostProtection: true,
	})
	return srv, handler
}

type nodeListInput struct {
	Tag string `json:"tag,omitempty" jsonschema:"Optional tag filter to list only matching nodes."`
}

type nodeView struct {
	store.Node
	EffectiveRoute string `json:"effective_route"`
}

type nodeListOutput struct {
	Count int        `json:"count"`
	Nodes []nodeView `json:"nodes"`
}

type nodeUpsertInput struct {
	ID              string   `json:"id" jsonschema:"Unique node identifier (letters, digits, dot, underscore, hyphen)."`
	Name            string   `json:"name,omitempty" jsonschema:"Human-readable display name."`
	Mode            string   `json:"mode" jsonschema:"Connection mode: local or ssh."`
	Host            string   `json:"host,omitempty" jsonschema:"Target hostname or IP for ssh mode."`
	Port            int      `json:"port,omitempty" jsonschema:"SSH port (defaults to 22)."`
	User            string   `json:"user,omitempty" jsonschema:"SSH login user (defaults to root)."`
	IdentityFile    string   `json:"identity_file,omitempty" jsonschema:"Optional SSH private key path on the MCP host."`
	JumpHost        string   `json:"jump_host,omitempty" jsonschema:"Optional default jump host: another node id or user@host[:port]."`
	ExtraSSHOptions []string `json:"extra_ssh_options,omitempty" jsonschema:"Optional safe OpenSSH Key=Value options."`
	Shell           string   `json:"shell,omitempty" jsonschema:"Shell used on target (defaults to sh)."`
	Tags            []string `json:"tags,omitempty" jsonschema:"Optional tags for filtering."`
	Services        []string `json:"services,omitempty" jsonschema:"Optional list of primary services running on this node."`
	Notes           string   `json:"notes,omitempty" jsonschema:"Optional description or operator notes."`
}

type nodeUpsertOutput struct {
	Node           store.Node `json:"node"`
	EffectiveRoute string     `json:"effective_route"`
}

type nodeRemoveInput struct {
	NodeID string `json:"node_id" jsonschema:"ID of the node to remove."`
	Force  bool   `json:"force,omitempty" jsonschema:"If true, clear jump_host on dependent nodes before deleting."`
}

type nodeRemoveOutput struct {
	Removed bool   `json:"removed"`
	NodeID  string `json:"node_id"`
}

type nodeTestInput struct {
	NodeID string `json:"node_id,omitempty" jsonschema:"Optional node ID to test; omit to test all registered nodes concurrently."`
	Via    string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type nodeTestOutput struct {
	Count   int               `json:"count"`
	Results []sshx.TestResult `json:"results"`
}

type systemStatusInput struct {
	NodeID string `json:"node_id" jsonschema:"Target node ID."`
	Via    string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type serviceStatusInput struct {
	NodeID  string `json:"node_id" jsonschema:"Target node ID."`
	Service string `json:"service,omitempty" jsonschema:"Optional systemd unit or docker container name filter."`
	Runtime string `json:"runtime,omitempty" jsonschema:"Target runtime: auto (default), systemd, or docker."`
	Via     string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type serviceLogsInput struct {
	NodeID  string `json:"node_id" jsonschema:"Target node ID."`
	Target  string `json:"target" jsonschema:"Systemd unit or docker container name."`
	Runtime string `json:"runtime,omitempty" jsonschema:"Target runtime: auto (default), systemd, or docker."`
	Lines   int    `json:"lines,omitempty" jsonschema:"Number of recent lines to return (default 100, max 1000)."`
	Since   string `json:"since,omitempty" jsonschema:"Optional relative or timestamp filter (e.g. '1h ago')."`
	Via     string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type serviceActionInput struct {
	NodeID  string `json:"node_id" jsonschema:"Target node ID."`
	Target  string `json:"target" jsonschema:"Systemd unit or docker container name."`
	Runtime string `json:"runtime" jsonschema:"Explicit runtime required: systemd or docker."`
	Action  string `json:"action" jsonschema:"Service action: start, stop, restart, or reload."`
	Via     string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type execInput struct {
	NodeID     string `json:"node_id" jsonschema:"Target node ID."`
	Command    string `json:"command" jsonschema:"Shell command to execute on the target node."`
	Via        string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds (1..300)."`
}

type readFileInput struct {
	NodeID    string `json:"node_id" jsonschema:"Target node ID."`
	Path      string `json:"path" jsonschema:"Absolute or relative path to read."`
	StartLine int    `json:"start_line,omitempty" jsonschema:"Optional 1-based start line."`
	EndLine   int    `json:"end_line,omitempty" jsonschema:"Optional 1-based end line."`
	TailLines int    `json:"tail_lines,omitempty" jsonschema:"Optional tail line count (overrides start/end lines)."`
	Via       string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

type writeFileInput struct {
	NodeID  string `json:"node_id" jsonschema:"Target node ID."`
	Path    string `json:"path" jsonschema:"Target file path to write."`
	Content string `json:"content" jsonschema:"Full UTF-8 file content to write."`
	Backup  bool   `json:"backup,omitempty" jsonschema:"If true, copy existing file to .bak.<timestamp> before overwriting."`
	Via     string `json:"via,omitempty" jsonschema:"Optional route override: default, direct, another node ID, or user@host[:port]."`
}

func registerTools(srv *mcp.Server, cfg config.Config, st *store.Store, runner *sshx.Runner, aud *audit.Logger) {
	readOnly := &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: boolPtr(false),
		IdempotentHint:  true,
		OpenWorldHint:   boolPtr(false),
	}
	destructive := &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: boolPtr(true),
		IdempotentHint:  false,
		OpenWorldHint:   boolPtr(false),
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "node_list",
		Description: "List registered server nodes, their connection mode, tags, services, and resolved default jump route.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in nodeListInput) (*mcp.CallToolResult, nodeListOutput, error) {
		start := time.Now()
		nodes := st.List()
		views := make([]nodeView, 0, len(nodes))
		tagFilter := strings.TrimSpace(in.Tag)
		for _, n := range nodes {
			if tagFilter != "" && !containsString(n.Tags, tagFilter) {
				continue
			}
			_, route, err := st.ResolveJumpChain(n.ID, "")
			if err != nil {
				route = "invalid: " + err.Error()
			}
			views = append(views, nodeView{Node: n, EffectiveRoute: route})
		}
		recordAudit(ctx, aud, "node_list", "", "", fmt.Sprintf("count=%d tag=%q", len(views), tagFilter), 0, start, nil)
		return nil, nodeListOutput{Count: len(views), Nodes: views}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "node_upsert",
		Description: "Create or update a managed server node (including its default jump_host, tags, and services).",
		Annotations: destructive,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in nodeUpsertInput) (*mcp.CallToolResult, nodeUpsertOutput, error) {
		start := time.Now()
		if !cfg.AllowConfigMutations {
			err := fmt.Errorf("config mutations are disabled by ALLOW_CONFIG_MUTATIONS=false")
			recordAudit(ctx, aud, "node_upsert", in.ID, "", "blocked", 1, start, err)
			return nil, nodeUpsertOutput{}, err
		}
		saved, err := st.Upsert(store.Node{
			ID:              in.ID,
			Name:            in.Name,
			Mode:            in.Mode,
			Host:            in.Host,
			Port:            in.Port,
			User:            in.User,
			IdentityFile:    in.IdentityFile,
			JumpHost:        in.JumpHost,
			ExtraSSHOptions: in.ExtraSSHOptions,
			Shell:           in.Shell,
			Tags:            in.Tags,
			Services:        in.Services,
			Notes:           in.Notes,
		})
		if err != nil {
			recordAudit(ctx, aud, "node_upsert", in.ID, "", "failed", 1, start, err)
			return nil, nodeUpsertOutput{}, err
		}
		_, route, _ := st.ResolveJumpChain(saved.ID, "")
		recordAudit(ctx, aud, "node_upsert", saved.ID, route, "saved", 0, start, nil)
		return nil, nodeUpsertOutput{Node: saved, EffectiveRoute: route}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "node_remove",
		Description: "Remove a registered server node from inventory.",
		Annotations: destructive,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in nodeRemoveInput) (*mcp.CallToolResult, nodeRemoveOutput, error) {
		start := time.Now()
		if !cfg.AllowConfigMutations {
			err := fmt.Errorf("config mutations are disabled by ALLOW_CONFIG_MUTATIONS=false")
			recordAudit(ctx, aud, "node_remove", in.NodeID, "", "blocked", 1, start, err)
			return nil, nodeRemoveOutput{}, err
		}
		if err := st.Remove(in.NodeID, in.Force); err != nil {
			recordAudit(ctx, aud, "node_remove", in.NodeID, "", "failed", 1, start, err)
			return nil, nodeRemoveOutput{}, err
		}
		recordAudit(ctx, aud, "node_remove", in.NodeID, "", fmt.Sprintf("removed force=%v", in.Force), 0, start, nil)
		return nil, nodeRemoveOutput{Removed: true, NodeID: in.NodeID}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "node_test",
		Description: "Test SSH/local reachability and latency for a specific node or all nodes concurrently, with optional jump route override.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in nodeTestInput) (*mcp.CallToolResult, nodeTestOutput, error) {
		start := time.Now()
		var targets []store.Node
		if strings.TrimSpace(in.NodeID) != "" {
			n, ok := st.Get(in.NodeID)
			if !ok {
				err := fmt.Errorf("node %q not found", in.NodeID)
				recordAudit(ctx, aud, "node_test", in.NodeID, in.Via, "not_found", 1, start, err)
				return nil, nodeTestOutput{}, err
			}
			targets = []store.Node{n}
		} else {
			targets = st.List()
		}

		results := make([]sshx.TestResult, len(targets))
		var wg sync.WaitGroup
		for i, n := range targets {
			wg.Add(1)
			go func(idx int, node store.Node) {
				defer wg.Done()
				hops, route, err := st.ResolveJumpChain(node.ID, in.Via)
				if err != nil {
					results[idx] = sshx.TestResult{
						NodeID: node.ID,
						Name:   node.Name,
						Mode:   node.Mode,
						Route:  in.Via,
						Error:  err.Error(),
					}
					return
				}
				results[idx] = runner.TestNode(ctx, node, hops, route)
			}(i, n)
		}
		wg.Wait()

		sort.Slice(results, func(i, j int) bool { return results[i].NodeID < results[j].NodeID })
		recordAudit(ctx, aud, "node_test", in.NodeID, in.Via, fmt.Sprintf("tested=%d", len(results)), 0, start, nil)
		return nil, nodeTestOutput{Count: len(results), Results: results}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_system_status",
		Description: "Collect OS, uptime, load average, memory, disk usage, and Tailscale status from a managed node.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in systemStatusInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_system_status", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res := runner.SystemStatus(ctx, node, hops, route)
		recordAudit(ctx, aud, "server_system_status", node.ID, route, "system_status", res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_service_status",
		Description: "Inspect running systemd services and/or Docker containers on a managed node.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in serviceStatusInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_service_status", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res, err := runner.ServiceStatus(ctx, node, hops, route, in.Service, in.Runtime)
		if err != nil {
			recordAudit(ctx, aud, "server_service_status", node.ID, route, "invalid_args", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		recordAudit(ctx, aud, "server_service_status", node.ID, route, fmt.Sprintf("service=%q runtime=%q", in.Service, in.Runtime), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_service_logs",
		Description: "Read recent logs for a systemd unit or Docker container on a managed node.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in serviceLogsInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_service_logs", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res, err := runner.ServiceLogs(ctx, node, hops, route, in.Target, in.Runtime, in.Lines, in.Since)
		if err != nil {
			recordAudit(ctx, aud, "server_service_logs", node.ID, route, "invalid_args", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		recordAudit(ctx, aud, "server_service_logs", node.ID, route, fmt.Sprintf("target=%q lines=%d", in.Target, in.Lines), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_service_action",
		Description: "Start, stop, restart, or reload a systemd service or Docker container on a managed node.",
		Annotations: destructive,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in serviceActionInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_service_action", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res, err := runner.ServiceAction(ctx, node, hops, route, in.Target, in.Runtime, in.Action)
		if err != nil {
			recordAudit(ctx, aud, "server_service_action", node.ID, route, "invalid_args", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		recordAudit(ctx, aud, "server_service_action", node.ID, route, fmt.Sprintf("%s %s (%s)", in.Action, in.Target, in.Runtime), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_exec",
		Description: "Execute an arbitrary shell command on a managed node (with configurable jump route and bounded output).",
		Annotations: destructive,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		if strings.TrimSpace(in.Command) == "" {
			err := fmt.Errorf("command must not be empty")
			recordAudit(ctx, aud, "server_exec", in.NodeID, in.Via, "empty_command", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_exec", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		timeout := time.Duration(in.TimeoutSec) * time.Second
		if in.TimeoutSec > 300 {
			timeout = 300 * time.Second
		}
		res := runner.Run(ctx, node, hops, route, in.Command, "", timeout)
		recordAudit(ctx, aud, "server_exec", node.ID, route, truncateSummary(in.Command, 160), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_read_file",
		Description: "Read a file or line range/tail from a managed node.",
		Annotations: readOnly,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in readFileInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_read_file", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res, err := runner.ReadFile(ctx, node, hops, route, in.Path, in.StartLine, in.EndLine, in.TailLines)
		if err != nil {
			recordAudit(ctx, aud, "server_read_file", node.ID, route, "invalid_args", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		recordAudit(ctx, aud, "server_read_file", node.ID, route, fmt.Sprintf("path=%q", in.Path), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "server_write_file",
		Description: "Write a file atomically on a managed node, optionally creating a timestamped backup.",
		Annotations: destructive,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in writeFileInput) (*mcp.CallToolResult, sshx.ExecResult, error) {
		start := time.Now()
		node, hops, route, err := resolveNodeRoute(st, in.NodeID, in.Via)
		if err != nil {
			recordAudit(ctx, aud, "server_write_file", in.NodeID, in.Via, "resolve_failed", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		res, err := runner.WriteFile(ctx, node, hops, route, in.Path, in.Content, in.Backup)
		if err != nil {
			recordAudit(ctx, aud, "server_write_file", node.ID, route, "invalid_args", 1, start, err)
			return nil, sshx.ExecResult{}, err
		}
		recordAudit(ctx, aud, "server_write_file", node.ID, route, fmt.Sprintf("path=%q bytes=%d backup=%v", in.Path, len(in.Content), in.Backup), res.ExitCode, start, errOrNil(res.Error))
		return nil, res, nil
	})
}

func resolveNodeRoute(st *store.Store, nodeID, via string) (store.Node, []string, string, error) {
	node, ok := st.Get(nodeID)
	if !ok {
		return store.Node{}, nil, "", fmt.Errorf("node %q not found", nodeID)
	}
	hops, route, err := st.ResolveJumpChain(nodeID, via)
	if err != nil {
		return store.Node{}, nil, "", err
	}
	return node, hops, route, nil
}

func recordAudit(ctx context.Context, aud *audit.Logger, tool, node, route, summary string, exitCode int, start time.Time, err error) {
	id, _ := auth.IdentityFromContext(ctx)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	aud.Log(audit.Entry{
		Actor:      id.Actor(),
		ActorKind:  id.Kind,
		Tool:       tool,
		Node:       node,
		Route:      route,
		Summary:    summary,
		ExitCode:   exitCode,
		DurationMs: time.Since(start).Milliseconds(),
		Error:      errStr,
	})
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func truncateSummary(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func errOrNil(s string) error {
	if s == "" {
		return nil
	}
	return fmt.Errorf("%s", s)
}
