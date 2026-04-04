package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"phpipam-scan-agent/internal/config"
	"phpipam-scan-agent/internal/model"
)

type Client struct {
	baseURL string
	http    *http.Client
}

func New(baseURL string, httpClient *http.Client) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    httpClient,
	}
}

func (c *Client) Authenticate(ctx context.Context, cfg config.Config) (string, error) {
	if err := c.checkToken(ctx, cfg.API.AppCode); err != nil {
		return "", err
	}
	return cfg.API.AppCode, nil
}

func (c *Client) FindScanAgentByCode(ctx context.Context, token, code string) (model.ScanAgent, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/tools/scanagents/", nil)
	if err != nil {
		return model.ScanAgent{}, err
	}
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do(req, token, &envelope); err != nil {
		return model.ScanAgent{}, err
	}

	for _, item := range envelope.Data {
		agent := model.ScanAgent{
			ID:   stringify(item["id"]),
			Name: stringify(item["name"]),
			Code: stringify(item["code"]),
			Type: stringify(item["type"]),
		}
		if agent.Code == code {
			return agent, nil
		}
	}
	return model.ScanAgent{}, fmt.Errorf("scanagent with code %q not found via official API tools/scanagents", code)
}

func (c *Client) TouchScanAgent(ctx context.Context, token, agentID string, when time.Time) error {
	body := map[string]string{
		"last_access": formatPHPIPAMTime(when),
	}
	req, err := c.newJSONRequest(ctx, http.MethodPatch, c.baseURL+"/tools/scanagents/"+agentID+"/", body)
	if err != nil {
		return err
	}
	return c.do(req, token, nil)
}

func (c *Client) FetchAgentSubnets(ctx context.Context, token, agentID string) ([]model.Subnet, error) {
	u, err := url.Parse(c.baseURL + "/subnets/")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("filter_by", "scanAgent")
	q.Set("filter_value", agentID)
	q.Set("links", "false")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do(req, token, &envelope); err != nil {
		return nil, err
	}

	subnets := make([]model.Subnet, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		subnets = append(subnets, model.Subnet{
			ID:             stringify(item["id"]),
			Subnet:         firstNonEmpty(item["subnet"], item["network"]),
			Mask:           stringify(item["mask"]),
			ResolveDNS:     boolish(item["resolveDNS"]),
			ScanAgent:      stringify(item["scanAgent"]),
			PingSubnet:     boolish(item["pingSubnet"]),
			DiscoverSubnet: boolish(item["discoverSubnet"]),
			IsFolder:       boolish(item["isFolder"]),
			MasterSubnetID: stringify(item["masterSubnetId"]),
			SectionID:      stringify(item["sectionId"]),
			NameserverID:   stringify(item["nameserverId"]),
		})
	}
	return subnets, nil
}

func (c *Client) FetchSubnetAddresses(ctx context.Context, token, subnetID string) ([]model.Address, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/subnets/"+subnetID+"/addresses/", nil)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do(req, token, &envelope); err != nil {
		if strings.Contains(err.Error(), "404") {
			return nil, nil
		}
		return nil, err
	}

	addresses := make([]model.Address, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		addresses = append(addresses, model.Address{
			ID:          stringify(item["id"]),
			IP:          normalizeIPValue(item),
			Hostname:    stringify(item["hostname"]),
			LastSeen:    stringify(item["lastSeen"]),
			ExcludePing: boolish(item["excludePing"]),
		})
	}
	return addresses, nil
}

func (c *Client) FetchSubnetSlaves(ctx context.Context, token, subnetID string) ([]model.Subnet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/subnets/"+subnetID+"/slaves/", nil)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do(req, token, &envelope); err != nil {
		if strings.Contains(err.Error(), "404") {
			return nil, nil
		}
		return nil, err
	}
	out := make([]model.Subnet, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		out = append(out, model.Subnet{ID: stringify(item["id"])})
	}
	return out, nil
}

func (c *Client) UpdateAddressLastSeen(ctx context.Context, token, addressID string, seenAt time.Time, hostname string) error {
	body := map[string]string{
		"lastSeen": formatPHPIPAMTime(seenAt),
	}
	if strings.TrimSpace(hostname) != "" {
		body["hostname"] = hostname
	}
	req, err := c.newJSONRequest(ctx, http.MethodPatch, c.baseURL+"/addresses/"+addressID+"/", body)
	if err != nil {
		return err
	}
	return c.do(req, token, nil)
}

func (c *Client) CreateDiscoveredAddress(ctx context.Context, token string, subnetID string, host model.AliveHost, agentName string, seenAt time.Time) error {
	body := map[string]any{
		"subnetId":    subnetID,
		"ip":          host.IP,
		"hostname":    host.Hostname,
		"description": "-- autodiscovered --",
		"note":        fmt.Sprintf("This host was autodiscovered on %s by agent %s", formatPHPIPAMTime(seenAt), agentName),
		"lastSeen":    formatPHPIPAMTime(seenAt),
		"tag":         2,
	}
	req, err := c.newJSONRequest(ctx, http.MethodPost, c.baseURL+"/addresses/", body)
	if err != nil {
		return err
	}
	return c.do(req, token, nil)
}

func (c *Client) UpdateSubnetScanTime(ctx context.Context, token, subnetID string, mode model.Mode, when time.Time) error {
	field := "lastScan"
	if mode == model.ModeDiscover {
		field = "lastDiscovery"
	}
	body := map[string]string{
		"id":  subnetID,
		field: formatPHPIPAMTime(when),
	}
	req, err := c.newJSONRequest(ctx, http.MethodPatch, c.baseURL+"/subnets/", body)
	if err != nil {
		return err
	}
	return c.do(req, token, nil)
}

func (c *Client) checkToken(ctx context.Context, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/user/", nil)
	if err != nil {
		return err
	}
	return c.do(req, token, nil)
}

func (c *Client) newJSONRequest(ctx context.Context, method, url string, body any) (*http.Request, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal request %s %s: %w", method, url, err)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create request %s %s: %w", method, url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func (c *Client) do(req *http.Request, token string, out any) error {
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	if token != "" {
		req.Header.Set("token", token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", req.Method, req.URL.Path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s returned %s: %s", req.Method, req.URL.Path, resp.Status, strings.TrimSpace(string(respBytes)))
	}
	if out == nil {
		return nil
	}
	if len(respBytes) == 0 {
		return fmt.Errorf("%s %s returned empty body", req.Method, req.URL.Path)
	}
	if err := json.Unmarshal(respBytes, out); err != nil {
		return fmt.Errorf("decode response %s %s: %w", req.Method, req.URL.Path, err)
	}
	return nil
}

func stringify(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", x)
	}
}

func firstNonEmpty(values ...any) string {
	for _, v := range values {
		s := stringify(v)
		if s != "" {
			return s
		}
	}
	return ""
}

func boolish(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.TrimSpace(strings.ToLower(x)) {
		case "1", "true", "yes":
			return true
		default:
			return false
		}
	case float64:
		return x != 0
	case int:
		return x != 0
	default:
		return false
	}
}

func normalizeIPValue(item map[string]any) string {
	for _, key := range []string{"ip", "ip_addr"} {
		if value, ok := item[key]; ok {
			raw := stringify(value)
			if raw == "" {
				continue
			}
			if strings.Count(raw, ".") == 3 {
				return raw
			}
			if n, err := strconv.ParseUint(raw, 10, 32); err == nil {
				return fmt.Sprintf("%d.%d.%d.%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
			}
		}
	}
	return ""
}

func formatPHPIPAMTime(t time.Time) string {
	return t.Format("2006-01-02 15:04:05")
}
