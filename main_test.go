package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestLoadConfigValidation(t *testing.T) {
	t.Setenv("APP_KEY", "")
	t.Setenv("CF_API_KEY", "")
	t.Setenv("CF_ZONE", "")
	t.Setenv("CF_RECORD", "")

	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for missing env vars")
	}

	t.Setenv("APP_KEY", "secret-app")
	t.Setenv("CF_API_KEY", "cf-tok")
	t.Setenv("CF_ZONE", "example.com")
	t.Setenv("CF_RECORD", "dyn.example.com")
	t.Setenv("PORT", "9090")

	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.port != "9090" || cfg.zone != "example.com" || cfg.record != "dyn.example.com" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestCloudflareClientAndHandlers(t *testing.T) {
	var mu sync.Mutex
	records := map[string]cfDNSRecord{
		"A": {ID: "rec-a", Type: "A", Name: "dyn.example.com", Content: "1.1.1.1", Proxied: true, TTL: 120},
	}
	putCount := 0
	postCount := 0
	var lastPut cfDNSUpdateRequest

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(cfZonesResponse{
				Success: true,
				Result:  []cfZone{{ID: "zone-123", Name: "example.com", Status: "active"}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-123/dns_records":
			recType := r.URL.Query().Get("type")
			var out []cfDNSRecord
			if recType == "" {
				for _, rec := range records {
					out = append(out, rec)
				}
			} else if rec, ok := records[recType]; ok {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(cfDNSResponse{Success: true, Result: out})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/zones/zone-123/dns_records/"):
			var req cfDNSUpdateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			putCount++
			lastPut = req
			records[req.Type] = cfDNSRecord{ID: "rec-a", Type: req.Type, Name: req.Name, Content: req.Content, Proxied: req.Proxied, TTL: req.TTL}
			_ = json.NewEncoder(w).Encode(cfDNSWriteResponse{Success: true})

		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-123/dns_records":
			var req cfDNSUpdateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			postCount++
			records[req.Type] = cfDNSRecord{ID: "rec-aaaa", Type: req.Type, Name: req.Name, Content: req.Content, Proxied: req.Proxied, TTL: req.TTL}
			_ = json.NewEncoder(w).Encode(cfDNSWriteResponse{Success: true})

		default:
			http.NotFound(w, r)
		}
	}))
	defer cfSrv.Close()

	origBase := cfAPIBaseURL
	cfAPIBaseURL = cfSrv.URL
	defer func() { cfAPIBaseURL = origBase }()

	ctx := context.Background()
	zoneID, err := getZoneID(ctx, "cf-tok", "example.com")
	if err != nil || zoneID != "zone-123" {
		t.Fatalf("getZoneID = %q, err=%v", zoneID, err)
	}

	ipv4, ipv6, err := getCurrentDNSRecords(ctx, "cf-tok", zoneID, "dyn.example.com")
	if err != nil || ipv4 != "1.1.1.1" || ipv6 != "" {
		t.Fatalf("getCurrentDNSRecords = (%q, %q), err=%v", ipv4, ipv6, err)
	}

	cfg := &config{appKey: "my-key", apiKey: "cf-tok", zone: "example.com", zoneID: zoneID, record: "dyn.example.com", port: "8080"}
	st := &status{}
	st.Update(ipv4, ipv6, "initialized")
	h := newRouter(cfg, st)

	// Invalid key -> 401
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=wrong&ipv4=2.2.2.2", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad key = %d, want 401", rec.Code)
	}

	// Missing IPs -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=my-key", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing ips = %d, want 400", rec.Code)
	}

	// Invalid IPv4 / IPv6 -> 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=my-key&ipv4=2001:db8::1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("ipv6 in ipv4 param = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=my-key&ipv6=1.2.3.4", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("ipv4 in ipv6 param = %d, want 400", rec.Code)
	}

	// Same IPv4 (no-op) skips PUT
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=my-key&ipv4=1.1.1.1", nil))
	if rec.Code != http.StatusOK || putCount != 0 {
		t.Fatalf("no-op update = %d putCount=%d, want 200 and 0", rec.Code, putCount)
	}

	// New IPv4 updates via PUT preserving Proxied/TTL, new IPv6 creates via POST
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?key=my-key&ipv4=2.2.2.2&ipv6=2001:db8::1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid update = %d body=%s", rec.Code, rec.Body.String())
	}
	if putCount != 1 || postCount != 1 {
		t.Fatalf("expected 1 PUT and 1 POST, got PUT=%d POST=%d", putCount, postCount)
	}
	if !lastPut.Proxied || lastPut.TTL != 120 {
		t.Fatalf("expected PUT to preserve Proxied=true and TTL=120, got %+v", lastPut)
	}

	// /status and /healthz return 200
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ipv4":"2.2.2.2"`) || !strings.Contains(rec.Body.String(), `"ipv6":"2001:db8::1"`) {
		t.Fatalf("/status = %d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", rec.Code)
	}
}
