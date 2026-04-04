package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadDefaultsAndHTTPSection(t *testing.T) {
	path := writeConfig(t, `
server_url: "https://example.com/"
scanagent_code: "abc"
api:
  app_id: "myapp"
  app_code: "token"
enable_reverse_dns: true
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ServerURL != "https://example.com" {
		t.Fatalf("ServerURL = %q", cfg.ServerURL)
	}
	if cfg.APIBaseURL() != "https://example.com/api/myapp" {
		t.Fatalf("APIBaseURL() = %q", cfg.APIBaseURL())
	}
	if cfg.Timeout != defaultTimeout {
		t.Fatalf("Timeout = %v", cfg.Timeout)
	}
	if cfg.Concurrency != defaultConcurrency {
		t.Fatalf("Concurrency = %d", cfg.Concurrency)
	}
	if cfg.Interval != defaultInterval {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if !cfg.EnableReverseDNS {
		t.Fatal("EnableReverseDNS = false, want true")
	}
	if cfg.DHCPDLeasesPath != "" {
		t.Fatalf("DHCPDLeasesPath = %q", cfg.DHCPDLeasesPath)
	}
}

func TestLoadCustomNumbers(t *testing.T) {
	path := writeConfig(t, `
server_url: "https://example.com"
scanagent_code: "abc"
api:
  app_id: "myapp"
  app_code: "token"
timeout_ms: 2500
concurrency: 16
interval: "2m"
enable_reverse_dns: false
dhcpd_leases_path: "/var/lib/dhcp/dhcpd.leases"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Timeout != 2500*time.Millisecond {
		t.Fatalf("Timeout = %v", cfg.Timeout)
	}
	if cfg.Concurrency != 16 {
		t.Fatalf("Concurrency = %d", cfg.Concurrency)
	}
	if cfg.Interval != 2*time.Minute {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if cfg.DHCPDLeasesPath != "/var/lib/dhcp/dhcpd.leases" {
		t.Fatalf("DHCPDLeasesPath = %q", cfg.DHCPDLeasesPath)
	}
}

func TestLoadRequiresFields(t *testing.T) {
	path := writeConfig(t, `scanagent_code: "abc"`)
	if _, err := Load(path); err == nil {
		t.Fatal("Load() error = nil, want error")
	}
}

func TestLoadFromEnvWithoutFile(t *testing.T) {
	t.Setenv("PHPIPAM_SERVER", "https://env.example.com")
	t.Setenv("PHPIPAM_AGENT_CODE", "env-agent")
	t.Setenv("PHPIPAM_APP_ID", "envapp")
	t.Setenv("PHPIPAM_APP_CODE", "envcode")
	t.Setenv("PHPIPAM_INTERVAL", "15m")
	t.Setenv("DHCPD_LEASES_FILE", "/env/dhcpd.leases")

	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ServerURL != "https://env.example.com" {
		t.Fatalf("ServerURL = %q", cfg.ServerURL)
	}
	if cfg.ScanAgentCode != "env-agent" {
		t.Fatalf("ScanAgentCode = %q", cfg.ScanAgentCode)
	}
	if cfg.API.AppID != "envapp" || cfg.API.AppCode != "envcode" {
		t.Fatalf("API = %+v", cfg.API)
	}
	if cfg.Interval != 15*time.Minute {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if cfg.DHCPDLeasesPath != "/env/dhcpd.leases" {
		t.Fatalf("DHCPDLeasesPath = %q", cfg.DHCPDLeasesPath)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	path := writeConfig(t, `
server_url: "https://file.example.com"
scanagent_code: "file-agent"
api:
  app_id: "fileapp"
  app_code: "filecode"
interval: "5m"
`)
	t.Setenv("PHPIPAM_SERVER", "https://env.example.com")
	t.Setenv("PHPIPAM_AGENT_CODE", "env-agent")
	t.Setenv("PHPIPAM_APP_ID", "envapp")
	t.Setenv("PHPIPAM_APP_CODE", "envcode")
	t.Setenv("PHPIPAM_INTERVAL", "20m")
	t.Setenv("DHCPD_LEASES_FILE", "/env/dhcpd.leases")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ServerURL != "https://env.example.com" || cfg.ScanAgentCode != "env-agent" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.API.AppID != "envapp" || cfg.API.AppCode != "envcode" {
		t.Fatalf("API = %+v", cfg.API)
	}
	if cfg.Interval != 20*time.Minute {
		t.Fatalf("Interval = %v", cfg.Interval)
	}
	if cfg.DHCPDLeasesPath != "/env/dhcpd.leases" {
		t.Fatalf("DHCPDLeasesPath = %q", cfg.DHCPDLeasesPath)
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "scanner.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}
