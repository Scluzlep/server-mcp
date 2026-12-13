package config

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime settings loaded from environment variables and an optional env file.
type Config struct {
	ListenAddr               string
	TeamDomain               string
	PolicyAUD                string
	AccessLocalDev           bool
	AccessAllowServiceTokens bool
	MCPBearerToken           string
	NodesFile                string
	NodesJSON                string
	AuditLogFile             string
	SSHControlDir            string
	DefaultExecTimeoutSec    int
	MaxOutputBytes           int
	AllowConfigMutations     bool
}

// Load parses configuration from an optional env file (without overriding existing OS env vars)
// and environment variables.
func Load(envFile string) (Config, error) {
	if envFile == "" {
		envFile = strings.TrimSpace(os.Getenv("ENV_FILE"))
	}
	if envFile != "" {
		if err := loadEnvFile(envFile); err != nil {
			return Config{}, err
		}
	}

	cfg := Config{
		ListenAddr:               envOrDefault("LISTEN_ADDR", "127.0.0.1:8787"),
		TeamDomain:               strings.TrimRight(strings.TrimSpace(os.Getenv("TEAM_DOMAIN")), "/"),
		PolicyAUD:                strings.TrimSpace(os.Getenv("POLICY_AUD")),
		AccessLocalDev:           envBool("ACCESS_LOCAL_DEV", false),
		AccessAllowServiceTokens: envBool("ACCESS_ALLOW_SERVICE_TOKENS", true),
		MCPBearerToken:           strings.TrimSpace(os.Getenv("MCP_BEARER_TOKEN")),
		NodesFile:                envOrDefault("NODES_FILE", "./nodes.json"),
		NodesJSON:                strings.TrimSpace(os.Getenv("NODES_JSON")),
		AuditLogFile:             strings.TrimSpace(os.Getenv("AUDIT_LOG_FILE")),
		SSHControlDir:            envOrDefault("SSH_CONTROL_DIR", "/tmp/servermcp-ssh"),
		DefaultExecTimeoutSec:    clampInt(envInt("DEFAULT_EXEC_TIMEOUT_SEC", 30), 1, 300),
		MaxOutputBytes:           clampInt(envInt("MAX_OUTPUT_BYTES", 65536), 4096, 1048576),
		AllowConfigMutations:     envBool("ALLOW_CONFIG_MUTATIONS", true),
	}

	if cfg.TeamDomain != "" && !strings.HasPrefix(cfg.TeamDomain, "https://") {
		return Config{}, fmt.Errorf("TEAM_DOMAIN must start with https://")
	}

	return cfg, nil
}

func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open env file %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan env file %q: %w", path, err)
	}
	return nil
}

func envOrDefault(key, def string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	return v
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return def
	}
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func clampInt(v, minVal, maxVal int) int {
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}
