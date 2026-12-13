package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Scluzlep/server-mcp/internal/audit"
	"github.com/Scluzlep/server-mcp/internal/auth"
	"github.com/Scluzlep/server-mcp/internal/config"
	"github.com/Scluzlep/server-mcp/internal/sshx"
	"github.com/Scluzlep/server-mcp/internal/store"
)

// Handler serves the built-in management Web UI behind the auth middleware.
type Handler struct {
	cfg    config.Config
	st     *store.Store
	runner *sshx.Runner
	aud    *audit.Logger
	auth   *auth.Verifier
}

// NewHandler creates the Web UI HTTP handler.
func NewHandler(cfg config.Config, st *store.Store, runner *sshx.Runner, aud *audit.Logger, verifier *auth.Verifier) *Handler {
	return &Handler{
		cfg:    cfg,
		st:     st,
		runner: runner,
		aud:    aud,
		auth:   verifier,
	}
}

// Register attaches Web UI routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", h.handleHome)
	mux.HandleFunc("POST /ui/nodes/save", h.handleSaveNode)
	mux.HandleFunc("POST /ui/nodes/delete", h.handleDeleteNode)
	mux.HandleFunc("POST /ui/nodes/test", h.handleTestNode)
}

type nodeRow struct {
	store.Node
	Endpoint       string
	EffectiveRoute string
	CustomJumpHost string
	TagsCSV        string
	ServicesCSV    string
	OptionsLines   string
}

type pageData struct {
	AuthSummary      string
	Actor            string
	ListenAddr       string
	MutationsAllowed bool
	Notice           string
	ErrorMsg         string
	Nodes            []nodeRow
	JumpCandidates   []store.Node
	Editing          *nodeRow
	TestResult       *sshx.TestResult
}

func (h *Handler) handleHome(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.IdentityFromContext(r.Context())
	nodes := h.st.List()

	rows := make([]nodeRow, 0, len(nodes))
	var jumpCandidates []store.Node
	var editing *nodeRow
	editID := strings.TrimSpace(r.URL.Query().Get("edit"))

	for _, n := range nodes {
		_, route, err := h.st.ResolveJumpChain(n.ID, "")
		if err != nil {
			route = "invalid: " + err.Error()
		}
		endpoint := "local host"
		if n.Mode == store.ModeSSH {
			port := n.Port
			if port == 0 {
				port = 22
			}
			user := n.User
			if user == "" {
				user = "root"
			}
			endpoint = fmt.Sprintf("%s@%s:%d", user, n.Host, port)
			jumpCandidates = append(jumpCandidates, n)
		}
		row := nodeRow{
			Node:           n,
			Endpoint:       endpoint,
			EffectiveRoute: route,
			TagsCSV:        strings.Join(n.Tags, ", "),
			ServicesCSV:    strings.Join(n.Services, ", "),
			OptionsLines:   strings.Join(n.ExtraSSHOptions, "\n"),
		}
		if n.JumpHost != "" {
			if jn, ok := h.st.Get(n.JumpHost); !ok || jn.Mode != store.ModeSSH {
				row.CustomJumpHost = n.JumpHost
			}
		}
		rows = append(rows, row)
		if editID != "" && n.ID == editID {
			copyRow := row
			editing = &copyRow
		}
	}

	var notice, errMsg string
	switch r.URL.Query().Get("status") {
	case "saved":
		notice = "Node saved to " + h.cfg.NodesFile
	case "deleted":
		notice = "Node removed."
	}
	if qErr := strings.TrimSpace(r.URL.Query().Get("error")); qErr != "" {
		errMsg = qErr
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
	if err := uiTmpl.Execute(w, pageData{
		AuthSummary:      h.auth.AuthSummary(),
		Actor:            id.Actor(),
		ListenAddr:       h.cfg.ListenAddr,
		MutationsAllowed: h.cfg.AllowConfigMutations,
		Notice:           notice,
		ErrorMsg:         errMsg,
		Nodes:            rows,
		JumpCandidates:   jumpCandidates,
		Editing:          editing,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (h *Handler) handleSaveNode(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginPOST(r) {
		http.Error(w, "Forbidden: cross-origin form submission rejected", http.StatusForbidden)
		return
	}
	if !h.cfg.AllowConfigMutations {
		redirectError(w, r, "Config mutations are disabled (ALLOW_CONFIG_MUTATIONS=false)")
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectError(w, r, err.Error())
		return
	}

	port := 22
	if pStr := strings.TrimSpace(r.FormValue("port")); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil {
			redirectError(w, r, "invalid port")
			return
		}
		port = p
	}

	jump := strings.TrimSpace(r.FormValue("jump_host"))
	if customJump := strings.TrimSpace(r.FormValue("jump_host_custom")); jump == "__custom__" || (jump == "" && customJump != "") {
		jump = customJump
	}

	node := store.Node{
		ID:              strings.TrimSpace(r.FormValue("id")),
		Name:            strings.TrimSpace(r.FormValue("name")),
		Mode:            strings.TrimSpace(r.FormValue("mode")),
		Host:            strings.TrimSpace(r.FormValue("host")),
		Port:            port,
		User:            strings.TrimSpace(r.FormValue("user")),
		IdentityFile:    strings.TrimSpace(r.FormValue("identity_file")),
		JumpHost:        jump,
		ExtraSSHOptions: splitLines(r.FormValue("extra_ssh_options")),
		Shell:           strings.TrimSpace(r.FormValue("shell")),
		Tags:            splitCSV(r.FormValue("tags")),
		Services:        splitCSV(r.FormValue("services")),
		Notes:           strings.TrimSpace(r.FormValue("notes")),
	}

	start := time.Now()
	saved, err := h.st.Upsert(node)
	id, _ := auth.IdentityFromContext(r.Context())
	if err != nil {
		h.aud.Log(audit.Entry{Actor: id.Actor(), ActorKind: id.Kind, Tool: "ui_node_save", Node: node.ID, ExitCode: 1, DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		redirectError(w, r, err.Error())
		return
	}
	_, route, _ := h.st.ResolveJumpChain(saved.ID, "")
	h.aud.Log(audit.Entry{Actor: id.Actor(), ActorKind: id.Kind, Tool: "ui_node_save", Node: saved.ID, Route: route, Summary: "saved via web ui", DurationMs: time.Since(start).Milliseconds()})
	http.Redirect(w, r, "/?status=saved", http.StatusSeeOther)
}

func (h *Handler) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginPOST(r) {
		http.Error(w, "Forbidden: cross-origin form submission rejected", http.StatusForbidden)
		return
	}
	if !h.cfg.AllowConfigMutations {
		redirectError(w, r, "Config mutations are disabled (ALLOW_CONFIG_MUTATIONS=false)")
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectError(w, r, err.Error())
		return
	}
	nodeID := strings.TrimSpace(r.FormValue("id"))
	force := r.FormValue("force") == "true" || r.FormValue("force") == "on"

	start := time.Now()
	id, _ := auth.IdentityFromContext(r.Context())
	if err := h.st.Remove(nodeID, force); err != nil {
		h.aud.Log(audit.Entry{Actor: id.Actor(), ActorKind: id.Kind, Tool: "ui_node_delete", Node: nodeID, ExitCode: 1, DurationMs: time.Since(start).Milliseconds(), Error: err.Error()})
		redirectError(w, r, err.Error())
		return
	}
	h.aud.Log(audit.Entry{Actor: id.Actor(), ActorKind: id.Kind, Tool: "ui_node_delete", Node: nodeID, Summary: fmt.Sprintf("deleted via web ui force=%v", force), DurationMs: time.Since(start).Milliseconds()})
	http.Redirect(w, r, "/?status=deleted", http.StatusSeeOther)
}

func (h *Handler) handleTestNode(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginPOST(r) {
		http.Error(w, "Forbidden: cross-origin form submission rejected", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectError(w, r, err.Error())
		return
	}
	nodeID := strings.TrimSpace(r.FormValue("id"))
	via := strings.TrimSpace(r.FormValue("via"))

	n, ok := h.st.Get(nodeID)
	if !ok {
		redirectError(w, r, fmt.Sprintf("node %q not found", nodeID))
		return
	}
	hops, route, err := h.st.ResolveJumpChain(nodeID, via)
	if err != nil {
		redirectError(w, r, err.Error())
		return
	}

	start := time.Now()
	res := h.runner.TestNode(r.Context(), n, hops, route)
	id, _ := auth.IdentityFromContext(r.Context())
	exitCode := 0
	if !res.Reachable {
		exitCode = 1
	}
	h.aud.Log(audit.Entry{Actor: id.Actor(), ActorKind: id.Kind, Tool: "ui_node_test", Node: nodeID, Route: route, ExitCode: exitCode, DurationMs: time.Since(start).Milliseconds(), Error: res.Error})

	if res.Reachable {
		http.Redirect(w, r, "/?status=saved&error="+url.QueryEscape(fmt.Sprintf("TEST OK [%s %s]: host=%s kernel=%s (%dms)", res.NodeID, res.Route, res.Hostname, res.Kernel, res.LatencyMs)), http.StatusSeeOther)
		return
	}
	redirectError(w, r, fmt.Sprintf("TEST FAILED [%s %s]: %s", res.NodeID, res.Route, res.Error))
}

func isSameOriginPOST(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func redirectError(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/?error="+url.QueryEscape(msg), http.StatusSeeOther)
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	parts := strings.Split(s, "\n")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

var uiTmpl = template.Must(template.New("ui").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ServerMCP Fleet Console</title>
<style>
  :root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; }
  @media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b; --accent: #0284c7; } }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 16px 48px; }
  .header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; }
  .title { font-size: 22px; font-weight: 700; margin: 0; }
  .meta { font-size: 13px; color: var(--muted); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); font-size: 12px; margin-right: 4px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 20px; overflow-x: auto; }
  .alert { padding: 10px 14px; border-radius: 8px; margin-bottom: 16px; font-size: 14px; border: 1px solid var(--border); }
  .alert.ok { border-color: var(--ok); }
  .alert.err { border-color: var(--err); }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .actions { display: flex; gap: 6px; flex-wrap: wrap; }
  button, .btn { cursor: pointer; font: inherit; font-size: 13px; padding: 5px 10px; border-radius: 6px; border: 1px solid var(--border); background: transparent; color: var(--text); text-decoration: none; }
  button.primary { background: var(--accent); color: #fff; border-color: transparent; }
  button.danger { border-color: var(--err); color: var(--err); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  input, select, textarea { width: 100%; padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font: inherit; font-size: 14px; }
  textarea { min-height: 70px; resize: vertical; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 class="title">ServerMCP Fleet Console</h1>
      <div class="meta">MCP Endpoint: <code>/mcp</code> &middot; Auth: <strong>{{.AuthSummary}}</strong> &middot; Actor: <code>{{.Actor}}</code></div>
    </div>
    <div><a class="btn" href="/">Refresh</a></div>
  </div>

  {{if .Notice}}<div class="alert ok">{{.Notice}}</div>{{end}}
  {{if .ErrorMsg}}<div class="alert err">{{.ErrorMsg}}</div>{{end}}

  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">Registered Nodes ({{len .Nodes}})</h2>
    <table>
      <thead>
        <tr>
          <th>ID / Name</th>
          <th>Mode &amp; Target</th>
          <th>Default Route</th>
          <th>Services / Tags</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {{range .Nodes}}
        <tr>
          <td><strong>{{.ID}}</strong><br><span class="meta">{{.Name}}</span>{{if .Notes}}<br><span class="meta">{{.Notes}}</span>{{end}}</td>
          <td><span class="badge">{{.Mode}}</span><br><code>{{.Endpoint}}</code></td>
          <td><code>{{.EffectiveRoute}}</code></td>
          <td>
            {{range .Services}}<span class="badge">{{.}}</span>{{end}}
            {{range .Tags}}<span class="badge">#{{.}}</span>{{end}}
          </td>
          <td>
            <div class="actions">
              <form method="post" action="/ui/nodes/test" style="display:inline">
                <input type="hidden" name="id" value="{{.ID}}">
                <button type="submit">Test</button>
              </form>
              <a class="btn" href="/?edit={{.ID}}">Edit</a>
              {{if $.MutationsAllowed}}
              <form method="post" action="/ui/nodes/delete" style="display:inline" onsubmit="return confirm('Delete node {{.ID}}?')">
                <input type="hidden" name="id" value="{{.ID}}">
                <button class="danger" type="submit">Delete</button>
              </form>
              {{end}}
            </div>
          </td>
        </tr>
        {{else}}
        <tr><td colspan="5" class="meta">No nodes configured yet. Add one below.</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if .MutationsAllowed}}
  <div class="card">
    <h2 style="margin-top:0;font-size:16px;">{{if .Editing}}Edit Node: {{.Editing.ID}}{{else}}Add / Update Node{{end}}</h2>
    <form method="post" action="/ui/nodes/save">
      <div class="grid">
        <div>
          <label>Node ID *</label>
          <input name="id" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}" value="{{if .Editing}}{{.Editing.ID}}{{end}}" placeholder="e.g. vps-us-1">
        </div>
        <div>
          <label>Display Name</label>
          <input name="name" value="{{if .Editing}}{{.Editing.Name}}{{end}}" placeholder="e.g. US Node 1">
        </div>
        <div>
          <label>Mode *</label>
          <select name="mode">
            <option value="ssh" {{if .Editing}}{{if eq .Editing.Mode "ssh"}}selected{{end}}{{else}}selected{{end}}>ssh</option>
            <option value="local" {{if .Editing}}{{if eq .Editing.Mode "local"}}selected{{end}}{{end}}>local</option>
          </select>
        </div>
        <div>
          <label>Host (SSH)</label>
          <input name="host" value="{{if .Editing}}{{.Editing.Host}}{{end}}" placeholder="192.0.2.10 or host.example.com">
        </div>
        <div>
          <label>Port</label>
          <input name="port" type="number" min="1" max="65535" value="{{if .Editing}}{{if .Editing.Port}}{{.Editing.Port}}{{else}}22{{end}}{{else}}22{{end}}">
        </div>
        <div>
          <label>SSH User</label>
          <input name="user" value="{{if .Editing}}{{.Editing.User}}{{else}}root{{end}}" placeholder="root">
        </div>
        <div>
          <label>Identity File (optional)</label>
          <input name="identity_file" value="{{if .Editing}}{{.Editing.IdentityFile}}{{end}}" placeholder="/root/.ssh/id_ed25519">
        </div>
        <div>
          <label>Jump Host (ProxyJump)</label>
          <select name="jump_host" onchange="if(this.value!=='__custom__'){document.getElementById('jump_custom').value='';}">
            <option value="">Direct (no jump host)</option>
            {{range .JumpCandidates}}
            <option value="{{.ID}}" {{if $.Editing}}{{if eq $.Editing.JumpHost .ID}}selected{{end}}{{end}}>{{.ID}} ({{.Host}})</option>
            {{end}}
            <option value="__custom__" {{if .Editing}}{{if .Editing.CustomJumpHost}}selected{{end}}{{end}}>Custom user@host[:port]</option>
          </select>
        </div>
        <div>
          <label>Custom Jump Host (if Custom selected)</label>
          <input id="jump_custom" name="jump_host_custom" value="{{if .Editing}}{{.Editing.CustomJumpHost}}{{end}}" placeholder="root@192.0.2.2">
        </div>
        <div>
          <label>Shell</label>
          <input name="shell" value="{{if .Editing}}{{.Editing.Shell}}{{else}}sh{{end}}" placeholder="sh">
        </div>
        <div>
          <label>Tags (comma-separated)</label>
          <input name="tags" value="{{if .Editing}}{{.Editing.TagsCSV}}{{end}}" placeholder="vps, us, relay">
        </div>
        <div>
          <label>Services (comma-separated)</label>
          <input name="services" value="{{if .Editing}}{{.Editing.ServicesCSV}}{{end}}" placeholder="xray, haproxy">
        </div>
      </div>
      <div class="grid" style="margin-top:12px;">
        <div>
          <label>Extra SSH Options (one Key=Value per line)</label>
          <textarea name="extra_ssh_options" placeholder="HostKeyAlgorithms=+ssh-rsa">{{if .Editing}}{{.Editing.OptionsLines}}{{end}}</textarea>
        </div>
        <div>
          <label>Notes</label>
          <textarea name="notes" placeholder="Optional notes">{{if .Editing}}{{.Editing.Notes}}{{end}}</textarea>
        </div>
      </div>
      <div style="margin-top:14px; display:flex; gap:8px;">
        <button class="primary" type="submit">Save Node</button>
        {{if .Editing}}<a class="btn" href="/">Cancel Edit</a>{{end}}
      </div>
    </form>
  </div>
  {{end}}
</div>
</body>
</html>
`))
