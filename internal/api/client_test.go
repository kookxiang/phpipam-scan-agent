package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"phpipam-scan-agent/internal/config"
	"phpipam-scan-agent/internal/model"
)

func TestAuthenticateWithStaticToken(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/api/app/user/" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("token"); got != "static-token" {
			t.Fatalf("token header = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("content-type header = %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Fatalf("accept header = %q", got)
		}
		return jsonResponse(http.StatusOK, `{"code":200,"success":true}`), nil
	})})

	token, err := client.Authenticate(context.Background(), config.Config{
		API: config.APIConfig{
			AppCode: "static-token",
		},
	})
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if token != "static-token" {
		t.Fatalf("token = %q", token)
	}
}

func TestFindScanAgentByCode(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"code":200,"success":true,"data":[{"id":"1","name":"agent-a","code":"abc","type":"api"},{"id":"2","name":"agent-b","code":"def","type":"api"}]}`), nil
	})})

	agent, err := client.FindScanAgentByCode(context.Background(), "tok", "def")
	if err != nil {
		t.Fatalf("FindScanAgentByCode() error = %v", err)
	}
	if agent.ID != "2" || agent.Name != "agent-b" {
		t.Fatalf("agent = %+v", agent)
	}
}

func TestFetchSubnetAddressesNormalizesDecimalIP(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"code":200,"success":true,"data":[{"id":"7","ip_addr":"3232235777","excludePing":"1"}]}`), nil
	})})

	addresses, err := client.FetchSubnetAddresses(context.Background(), "tok", "10")
	if err != nil {
		t.Fatalf("FetchSubnetAddresses() error = %v", err)
	}
	if len(addresses) != 1 || addresses[0].IP != "192.168.1.1" || !addresses[0].ExcludePing {
		t.Fatalf("addresses = %+v", addresses)
	}
}

func TestTouchScanAgentSendsPatch(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/app/tools/scanagents/5/" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		return jsonResponse(http.StatusOK, `{"code":200,"success":true}`), nil
	})})

	if err := client.TouchScanAgent(context.Background(), "tok", "5", time.Unix(0, 0)); err != nil {
		t.Fatalf("TouchScanAgent() error = %v", err)
	}
}

func TestUpdateAddressLastSeenOnlySetsLastSeenWhenHostnameEmpty(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/app/addresses/7/" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["lastSeen"] == "" {
			t.Fatalf("lastSeen missing in body: %+v", body)
		}
		if _, ok := body["hostname"]; ok {
			t.Fatalf("unexpected hostname in body: %+v", body)
		}
		if _, ok := body["tag"]; ok {
			t.Fatalf("unexpected tag in body: %+v", body)
		}
		return jsonResponse(http.StatusOK, `{"code":200,"success":true}`), nil
	})})

	if err := client.UpdateAddressLastSeen(context.Background(), "tok", "7", time.Unix(0, 0), ""); err != nil {
		t.Fatalf("UpdateAddressLastSeen() error = %v", err)
	}
}

func TestUpdateAddressLastSeenSetsHostnameWhenPresent(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPatch {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/app/addresses/7/" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["lastSeen"] == "" {
			t.Fatalf("lastSeen missing in body: %+v", body)
		}
		if body["hostname"] != "host1.example.com" {
			t.Fatalf("hostname = %v", body["hostname"])
		}
		return jsonResponse(http.StatusOK, `{"code":200,"success":true}`), nil
	})})

	if err := client.UpdateAddressLastSeen(context.Background(), "tok", "7", time.Unix(0, 0), "host1.example.com"); err != nil {
		t.Fatalf("UpdateAddressLastSeen() error = %v", err)
	}
}

func TestCreateDiscoveredAddressDoesNotSetTag(t *testing.T) {
	client := New("https://example.com/api/app", &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/app/addresses/" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if _, ok := body["tag"]; ok {
			t.Fatalf("unexpected tag in body: %+v", body)
		}
		if body["hostname"] != "host1.example.com" {
			t.Fatalf("hostname = %v", body["hostname"])
		}
		return jsonResponse(http.StatusOK, `{"code":200,"success":true}`), nil
	})})

	err := client.CreateDiscoveredAddress(context.Background(), "tok", "7", model.AliveHost{
		IP:       "192.0.2.10",
		Hostname: "host1.example.com",
	}, "agent-a", time.Unix(0, 0))
	if err != nil {
		t.Fatalf("CreateDiscoveredAddress() error = %v", err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewBufferString(body)),
	}
}
