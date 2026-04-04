package config

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTimeout     = 1000 * time.Millisecond
	defaultConcurrency = 128
	defaultInterval    = 30 * time.Minute
)

type Config struct {
	ServerURL        string
	ScanAgentCode    string
	API              APIConfig
	Timeout          time.Duration
	Concurrency      int
	Interval         time.Duration
	EnableReverseDNS bool
	DHCPDLeasesPath  string
}

type APIConfig struct {
	AppID   string
	AppCode string
}

func Load(path string) (Config, error) {
	cfg := Config{
		Timeout:          defaultTimeout,
		Concurrency:      defaultConcurrency,
		Interval:         defaultInterval,
		EnableReverseDNS: true,
	}

	if path != "" {
		if err := loadFileInto(&cfg, path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return Config{}, err
			}
		}
	}

	applyEnvOverrides(&cfg)

	if cfg.ServerURL == "" {
		return Config{}, errors.New("server_url is required (or set PHPIPAM_SERVER)")
	}
	if cfg.ScanAgentCode == "" {
		return Config{}, errors.New("scanagent_code is required (or set PHPIPAM_AGENT_CODE)")
	}
	if cfg.API.AppID == "" {
		return Config{}, errors.New("api.app_id is required (or set PHPIPAM_APP_ID)")
	}
	if cfg.API.AppCode == "" {
		return Config{}, errors.New("api.app_code is required (or set PHPIPAM_APP_CODE)")
	}
	return cfg, nil
}

func (c Config) APIBaseURL() string {
	return c.ServerURL + "/api/" + c.API.AppID
}

func (c Config) HTTPClient() (*http.Client, error) {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: c.Timeout,
	}

	return &http.Client{
		Timeout:   c.Timeout * 3,
		Transport: transport,
	}, nil
}

func loadFileInto(cfg *Config, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	section := ""
	scanner := bufio.NewScanner(f)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		raw := scanner.Text()
		indented := len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t')
		trimmed := strings.TrimSpace(stripComment(raw))
		if trimmed == "" {
			continue
		}
		if strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed[:len(trimmed)-1], ":") {
			section = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if !indented {
			section = ""
		}

		key, value, ok := splitKV(trimmed)
		if !ok {
			return fmt.Errorf("parse config line %d: expected key: value", lineNo)
		}
		value = unquote(value)

		switch section {
		case "":
			switch key {
			case "server_url":
				cfg.ServerURL = strings.TrimRight(value, "/")
			case "scanagent_code":
				cfg.ScanAgentCode = value
			case "timeout_ms":
				ms, err := strconv.Atoi(value)
				if err != nil || ms <= 0 {
					return fmt.Errorf("line %d: timeout_ms must be a positive integer", lineNo)
				}
				cfg.Timeout = time.Duration(ms) * time.Millisecond
			case "concurrency":
				c, err := strconv.Atoi(value)
				if err != nil || c <= 0 {
					return fmt.Errorf("line %d: concurrency must be a positive integer", lineNo)
				}
				cfg.Concurrency = c
			case "interval":
				d, err := time.ParseDuration(value)
				if err != nil || d <= 0 {
					return fmt.Errorf("line %d: interval must be a positive duration like 30m", lineNo)
				}
				cfg.Interval = d
			case "enable_reverse_dns":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return fmt.Errorf("line %d: enable_reverse_dns must be true or false", lineNo)
				}
				cfg.EnableReverseDNS = b
			case "dhcpd_leases_path":
				cfg.DHCPDLeasesPath = value
			default:
				return fmt.Errorf("line %d: unknown top-level key %q", lineNo, key)
			}
		case "api":
			switch key {
			case "app_id":
				cfg.API.AppID = value
			case "app_code":
				cfg.API.AppCode = value
			default:
				return fmt.Errorf("line %d: unknown api key %q", lineNo, key)
			}
		default:
			return fmt.Errorf("line %d: unknown section %q", lineNo, section)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan config: %w", err)
	}
	return nil
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("PHPIPAM_SERVER")); v != "" {
		cfg.ServerURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("PHPIPAM_AGENT_CODE")); v != "" {
		cfg.ScanAgentCode = v
	}
	if v := strings.TrimSpace(os.Getenv("PHPIPAM_APP_ID")); v != "" {
		cfg.API.AppID = v
	}
	if v := strings.TrimSpace(os.Getenv("PHPIPAM_APP_CODE")); v != "" {
		cfg.API.AppCode = v
	}
	if v := strings.TrimSpace(os.Getenv("PHPIPAM_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Interval = d
		}
	}
	if v := strings.TrimSpace(os.Getenv("DHCPD_LEASES_FILE")); v != "" {
		cfg.DHCPDLeasesPath = v
	}
}

func stripComment(s string) string {
	inSingle := false
	inDouble := false
	for i, r := range s {
		switch r {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return s[:i]
			}
		}
	}
	return s
}

func splitKV(s string) (string, string, bool) {
	idx := strings.Index(s, ":")
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
