package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Scluzlep/server-mcp/internal/store"
)

var (
	serviceTargetRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@:-]{0,127}$`)
	validActions       = map[string]bool{
		"start":   true,
		"stop":    true,
		"restart": true,
		"reload":  true,
	}
)

// Runner executes commands locally or over OpenSSH with optional ProxyJump routing.
type Runner struct {
	SSHControlDir      string
	DefaultTimeout     time.Duration
	MaxOutputBytes     int
	AllowConfigMutable bool
}

// ExecResult captures command execution output and metadata.
type ExecResult struct {
	NodeID     string `json:"node_id"`
	Route      string `json:"route"`
	Command    string `json:"command,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// TestResult captures connectivity check output for one node.
type TestResult struct {
	NodeID     string `json:"node_id"`
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	Route      string `json:"route"`
	Reachable  bool   `json:"reachable"`
	Hostname   string `json:"hostname,omitempty"`
	Kernel     string `json:"kernel,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
}

// BuildSSHArgs builds the OpenSSH argument slice cleanly without shell interpolation.
func BuildSSHArgs(node store.Node, hops []string, controlDir string, remoteCmd string) []string {
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=2",
		"-o", "StrictHostKeyChecking=accept-new",
	}

	if runtime.GOOS != "windows" && controlDir != "" {
		args = append(args,
			"-o", "ControlMaster=auto",
			"-o", "ControlPersist=120s",
			"-o", "ControlPath="+filepath.Join(controlDir, "cm-%C"),
		)
	}

	if len(hops) > 0 {
		args = append(args, "-J", strings.Join(hops, ","))
	}

	if node.IdentityFile != "" {
		args = append(args, "-i", node.IdentityFile, "-o", "IdentitiesOnly=yes")
	}
	if node.Port > 0 && node.Port != 22 {
		args = append(args, "-p", fmt.Sprintf("%d", node.Port))
	}
	for _, opt := range node.ExtraSSHOptions {
		args = append(args, "-o", opt)
	}

	user := node.User
	if user == "" {
		user = "root"
	}
	args = append(args, user+"@"+node.Host, "--", remoteCmd)
	return args
}

// Run executes command on node via resolved hops (or locally if mode == "local").
func (r *Runner) Run(ctx context.Context, node store.Node, hops []string, route string, command string, stdinData string, timeout time.Duration) ExecResult {
	start := time.Now()
	if timeout <= 0 {
		timeout = r.DefaultTimeout
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxBytes := r.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = 65536
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if node.Mode == store.ModeLocal {
		shell := node.Shell
		if shell == "" {
			if runtime.GOOS == "windows" {
				shell = "cmd"
			} else {
				shell = "sh"
			}
		}
		if runtime.GOOS == "windows" && strings.EqualFold(filepath.Base(shell), "cmd") {
			cmd = exec.CommandContext(runCtx, shell, "/C", command)
		} else {
			cmd = exec.CommandContext(runCtx, shell, "-c", command)
		}
	} else {
		if runtime.GOOS != "windows" && r.SSHControlDir != "" {
			_ = os.MkdirAll(r.SSHControlDir, 0o700)
		}
		shell := node.Shell
		if shell == "" {
			shell = "sh"
		}
		wrapped := fmt.Sprintf("%s -c %s", shell, ShellQuote(command))
		args := BuildSSHArgs(node, hops, r.SSHControlDir, wrapped)
		cmd = exec.CommandContext(runCtx, "ssh", args...)
	}

	if stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	}

	stdoutBuf := &boundedBuffer{limit: maxBytes}
	stderrBuf := &boundedBuffer{limit: maxBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	dur := time.Since(start).Milliseconds()

	res := ExecResult{
		NodeID:     node.ID,
		Route:      route,
		Command:    command,
		Stdout:     stdoutBuf.String(),
		Stderr:     stderrBuf.String(),
		Truncated:  stdoutBuf.Truncated() || stderrBuf.Truncated(),
		DurationMs: dur,
	}

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		res.Error = fmt.Sprintf("command timed out after %s", timeout)
		return res
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		res.Error = err.Error()
	}
	return res
}

// TestNode verifies reachability on a node (local or SSH).
func (r *Runner) TestNode(ctx context.Context, node store.Node, hops []string, route string) TestResult {
	const probeCmd = "uname -n && uname -srm"
	res := r.Run(ctx, node, hops, route, probeCmd, "", 12*time.Second)

	out := TestResult{
		NodeID:    node.ID,
		Name:      node.Name,
		Mode:      node.Mode,
		Route:     route,
		LatencyMs: res.DurationMs,
	}
	if res.ExitCode == 0 && res.Error == "" {
		out.Reachable = true
		lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
		if len(lines) >= 1 {
			out.Hostname = strings.TrimSpace(lines[0])
		}
		if len(lines) >= 2 {
			out.Kernel = strings.TrimSpace(lines[1])
		}
		return out
	}

	errMsg := strings.TrimSpace(res.Stderr)
	if errMsg == "" {
		errMsg = res.Error
	}
	if errMsg == "" {
		errMsg = fmt.Sprintf("exit code %d", res.ExitCode)
	}
	out.Error = errMsg
	return out
}

// SystemStatus collects POSIX-compatible host metrics (supports Debian/RHEL & BusyBox/OpenWrt).
func (r *Runner) SystemStatus(ctx context.Context, node store.Node, hops []string, route string) ExecResult {
	script := strings.Join([]string{
		`echo "=== HOST ==="; uname -n; uname -a`,
		`echo "=== UPTIME ==="; uptime 2>/dev/null || cat /proc/uptime`,
		`echo "=== LOAD ==="; cat /proc/loadavg 2>/dev/null || true`,
		`echo "=== MEMORY ==="; free -m 2>/dev/null || head -n 5 /proc/meminfo 2>/dev/null || true`,
		`echo "=== DISK ==="; df -h / 2>/dev/null || df -h 2>/dev/null || true`,
		`echo "=== TAILSCALE ==="; if command -v tailscale >/dev/null 2>&1; then tailscale ip -4 2>/dev/null || true; tailscale status --peers=false 2>/dev/null | head -n 5 || true; else echo "not installed"; fi`,
	}, "; ")
	return r.Run(ctx, node, hops, route, script, "", 15*time.Second)
}

// ServiceStatus inspects systemd units and/or docker containers.
func (r *Runner) ServiceStatus(ctx context.Context, node store.Node, hops []string, route, service, runtimeKind string) (ExecResult, error) {
	service = strings.TrimSpace(service)
	if service != "" && !serviceTargetRegex.MatchString(service) {
		return ExecResult{}, fmt.Errorf("invalid service name %q", service)
	}
	rt, err := normalizeRuntime(runtimeKind)
	if err != nil {
		return ExecResult{}, err
	}

	var parts []string
	if rt == "auto" || rt == "systemd" {
		if service == "" {
			parts = append(parts, `echo "=== SYSTEMD ==="; if command -v systemctl >/dev/null 2>&1; then systemctl list-units --type=service --state=running --no-pager --plain | head -n 40; else echo "systemctl not available"; fi`)
		} else {
			q := ShellQuote(service)
			parts = append(parts, fmt.Sprintf(`echo "=== SYSTEMD ==="; if command -v systemctl >/dev/null 2>&1; then systemctl status %s --no-pager -l 2>&1 | head -n 40; else echo "systemctl not available"; fi`, q))
		}
	}
	if rt == "auto" || rt == "docker" {
		if service == "" {
			parts = append(parts, `echo "=== DOCKER ==="; if command -v docker >/dev/null 2>&1; then docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Image}}" 2>&1 | head -n 40; else echo "docker not available"; fi`)
		} else {
			q := ShellQuote(service)
			parts = append(parts, fmt.Sprintf(`echo "=== DOCKER ==="; if command -v docker >/dev/null 2>&1; then docker ps -a --filter "name=%s" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}" 2>&1; else echo "docker not available"; fi`, q))
		}
	}

	return r.Run(ctx, node, hops, route, strings.Join(parts, "; "), "", 15*time.Second), nil
}

// ServiceLogs fetches logs from journalctl or docker logs.
func (r *Runner) ServiceLogs(ctx context.Context, node store.Node, hops []string, route, target, runtimeKind string, lines int, since string) (ExecResult, error) {
	target = strings.TrimSpace(target)
	if !serviceTargetRegex.MatchString(target) {
		return ExecResult{}, fmt.Errorf("invalid service/container target %q", target)
	}
	rt, err := normalizeRuntime(runtimeKind)
	if err != nil {
		return ExecResult{}, err
	}
	if lines <= 0 {
		lines = 100
	}
	if lines > 1000 {
		lines = 1000
	}
	since = strings.TrimSpace(since)
	if since != "" && strings.ContainsAny(since, "\r\n;&|`$<>") {
		return ExecResult{}, fmt.Errorf("invalid since parameter %q", since)
	}

	qTarget := ShellQuote(target)
	sinceFlag := ""
	if since != "" {
		sinceFlag = " --since " + ShellQuote(since)
	}

	var cmd string
	switch rt {
	case "systemd":
		cmd = fmt.Sprintf("journalctl -u %s -n %d --no-pager%s", qTarget, lines, sinceFlag)
	case "docker":
		cmd = fmt.Sprintf("docker logs --tail %d%s %s", lines, sinceFlag, qTarget)
	default:
		cmd = fmt.Sprintf(
			"if command -v docker >/dev/null 2>&1 && docker inspect %s >/dev/null 2>&1; then docker logs --tail %d%s %s; "+
				"elif command -v journalctl >/dev/null 2>&1; then journalctl -u %s -n %d --no-pager%s; "+
				"else echo 'neither docker container nor journalctl available' >&2; exit 1; fi",
			qTarget, lines, sinceFlag, qTarget, qTarget, lines, sinceFlag,
		)
	}
	return r.Run(ctx, node, hops, route, cmd, "", 20*time.Second), nil
}

// ServiceAction performs start/stop/restart/reload on a systemd unit or docker container.
func (r *Runner) ServiceAction(ctx context.Context, node store.Node, hops []string, route, target, runtimeKind, action string) (ExecResult, error) {
	target = strings.TrimSpace(target)
	if !serviceTargetRegex.MatchString(target) {
		return ExecResult{}, fmt.Errorf("invalid service/container target %q", target)
	}
	action = strings.ToLower(strings.TrimSpace(action))
	if !validActions[action] {
		return ExecResult{}, fmt.Errorf("invalid action %q: must be start, stop, restart, or reload", action)
	}
	rt, err := normalizeRuntime(runtimeKind)
	if err != nil {
		return ExecResult{}, err
	}
	if rt == "auto" {
		return ExecResult{}, fmt.Errorf("runtime must be explicitly specified as %q or %q for mutating service actions", "systemd", "docker")
	}
	if rt == "docker" && action == "reload" {
		return ExecResult{}, fmt.Errorf("docker runtime does not support reload action; use restart")
	}

	qTarget := ShellQuote(target)
	var cmd string
	if rt == "systemd" {
		cmd = fmt.Sprintf("systemctl %s %s && systemctl is-active %s", action, qTarget, qTarget)
	} else {
		cmd = fmt.Sprintf("docker %s %s", action, qTarget)
	}
	return r.Run(ctx, node, hops, route, cmd, "", 30*time.Second), nil
}

// ReadFile reads a file cleanly with optional line range or tail.
func (r *Runner) ReadFile(ctx context.Context, node store.Node, hops []string, route, path string, startLine, endLine, tailLines int) (ExecResult, error) {
	path = strings.TrimSpace(path)
	if path == "" || strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return ExecResult{}, fmt.Errorf("invalid file path")
	}
	qPath := ShellQuote(path)

	var cmd string
	switch {
	case tailLines > 0:
		if tailLines > 5000 {
			tailLines = 5000
		}
		cmd = fmt.Sprintf("tail -n %d -- %s", tailLines, qPath)
	case startLine > 0 && endLine >= startLine:
		cmd = fmt.Sprintf("sed -n '%d,%dp' -- %s", startLine, endLine, qPath)
	case startLine > 0:
		cmd = fmt.Sprintf("sed -n '%d,$p' -- %s", startLine, qPath)
	default:
		cmd = fmt.Sprintf("cat -- %s", qPath)
	}
	return r.Run(ctx, node, hops, route, cmd, "", 15*time.Second), nil
}

// WriteFile writes UTF-8 content to path via stdin, optionally backing up an existing file.
func (r *Runner) WriteFile(ctx context.Context, node store.Node, hops []string, route, path, content string, backup bool) (ExecResult, error) {
	path = strings.TrimSpace(path)
	if path == "" || strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return ExecResult{}, fmt.Errorf("invalid file path")
	}
	qPath := ShellQuote(path)

	var cmd string
	if backup {
		cmd = fmt.Sprintf(
			`set -e; p=%s; mkdir -p "$(dirname "$p")"; if [ -f "$p" ]; then cp -p "$p" "$p.bak.$(date +%%Y%%m%%d-%%H%%M%%S)"; fi; tmp="${p}.tmp.$$"; cat > "$tmp"; mv "$tmp" "$p"`,
			qPath,
		)
	} else {
		cmd = fmt.Sprintf(
			`set -e; p=%s; mkdir -p "$(dirname "$p")"; tmp="${p}.tmp.$$"; cat > "$tmp"; mv "$tmp" "$p"`,
			qPath,
		)
	}
	return r.Run(ctx, node, hops, route, cmd, content, 20*time.Second), nil
}

// ShellQuote wraps s in POSIX single quotes safely.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func normalizeRuntime(rt string) (string, error) {
	rt = strings.ToLower(strings.TrimSpace(rt))
	if rt == "" {
		return "auto", nil
	}
	switch rt {
	case "auto", "systemd", "docker":
		return rt, nil
	default:
		return "", fmt.Errorf("invalid runtime %q: must be auto, systemd, or docker", rt)
	}
}

type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	origLen := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return origLen, nil
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

var _ io.Writer = (*boundedBuffer)(nil)
