package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	cfAPIBaseURL = "https://api.cloudflare.com/client/v4"
	cfHTTPClient = &http.Client{Timeout: 15 * time.Second}
)

// Cloudflare API response types
type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZonesResponse struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
	Result  []cfZone     `json:"result"`
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
}

type cfDNSResponse struct {
	Success bool          `json:"success"`
	Errors  []cfAPIError  `json:"errors"`
	Result  []cfDNSRecord `json:"result"`
}

type cfDNSWriteResponse struct {
	Success bool         `json:"success"`
	Errors  []cfAPIError `json:"errors"`
}

type cfDNSUpdateRequest struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// holds the values from the url request
type updateRequest struct {
	AppKey string `json:"key"`
	IPv4   string `json:"ipv4,omitempty"`
	IPv6   string `json:"ipv6,omitempty"`
}

// holds the response values
type apiResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// holds the configuration values, read from envs
type config struct {
	appKey string
	apiKey string
	zone   string
	zoneID string
	record string
	port   string
}

// holds current status
type status struct {
	LastUpdated time.Time `json:"last_updated"`
	IPv4        string    `json:"ipv4"`
	IPv6        string    `json:"ipv6"`
	Status      string    `json:"status"`
	mu          sync.RWMutex
}

func main() {
	healthCheck := flag.Bool("health-check", false, "Run health check")
	flag.Parse()

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	if *healthCheck {
		runHealthCheck(port)
		return
	}

	log.Printf("Initializing server...")

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	initCtx, initCancel := context.WithTimeout(context.Background(), 30*time.Second)
	zoneID, err := getZoneID(initCtx, cfg.apiKey, cfg.zone)
	if err != nil {
		initCancel()
		log.Fatalf("Failed to get Zone ID: %v", err)
	}
	cfg.zoneID = zoneID

	st := &status{}

	ipv4, ipv6, err := getCurrentDNSRecords(initCtx, cfg.apiKey, cfg.zoneID, cfg.record)
	initCancel()
	if err != nil {
		log.Printf("Warning: Failed to get current DNS records: %v", err)
	} else {
		st.Update(ipv4, ipv6, "initialized")
		var ips []string
		if ipv4 != "" {
			ips = append(ips, fmt.Sprintf("IPv4: %s", ipv4))
		}
		if ipv6 != "" {
			ips = append(ips, fmt.Sprintf("IPv6: %s", ipv6))
		}
		if len(ips) > 0 {
			log.Printf("Current DNS records - %s", strings.Join(ips, ", "))
		}
	}

	log.Printf("Configured for %s", cfg.record)

	srv := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           newRouter(cfg, st),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("Server is ready to handle requests at :%s", cfg.port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	log.Printf("Server is shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("Server forced to shutdown: %v", err)
	}

	log.Printf("Server shutdown completed")
}

func newRouter(cfg *config, st *status) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		statusHandler(w, st)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rootHandler(w, r, cfg, st)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

// health check against the server as native go instead of using curl
func runHealthCheck(port string) {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/status")
	if err != nil {
		log.Fatalf("Health check failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("Health check failed: unexpected status %s", resp.Status)
	}
	os.Exit(0)
}

// Update status struct with new values
func (s *status) Update(ipv4, ipv6, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.LastUpdated = time.Now().UTC()
	if ipv4 != "" {
		s.IPv4 = ipv4
	}
	if ipv6 != "" {
		s.IPv6 = ipv6
	}
	s.Status = state
}

// use provided Zone to get the Zone ID
func getZoneID(ctx context.Context, apiKey, zoneName string) (string, error) {
	endpoint := fmt.Sprintf("%s/zones?name=%s", cfAPIBaseURL, url.QueryEscape(zoneName))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := cfHTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to list zones: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("zones API returned status %s", resp.Status)
	}

	var zones cfZonesResponse
	if err := json.NewDecoder(resp.Body).Decode(&zones); err != nil {
		return "", fmt.Errorf("failed to decode zones response: %w", err)
	}

	if !zones.Success {
		return "", fmt.Errorf("cloudflare zones API request failed")
	}

	for _, zone := range zones.Result {
		if strings.EqualFold(zone.Name, zoneName) {
			return zone.ID, nil
		}
	}
	return "", fmt.Errorf("zone %s not found", zoneName)
}

// load configuration from envs
func loadConfig() (*config, error) {
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	cfg := &config{
		appKey: strings.TrimSpace(os.Getenv("APP_KEY")),
		apiKey: strings.TrimSpace(os.Getenv("CF_API_KEY")),
		zone:   strings.TrimSpace(os.Getenv("CF_ZONE")),
		record: strings.TrimSpace(os.Getenv("CF_RECORD")),
		port:   port,
	}

	var missingVars []string
	if cfg.appKey == "" {
		missingVars = append(missingVars, "APP_KEY")
	}
	if cfg.apiKey == "" {
		missingVars = append(missingVars, "CF_API_KEY")
	}
	if cfg.zone == "" {
		missingVars = append(missingVars, "CF_ZONE")
	}
	if cfg.record == "" {
		missingVars = append(missingVars, "CF_RECORD")
	}

	if len(missingVars) > 0 {
		return nil, fmt.Errorf("missing required environment variables: %s", strings.Join(missingVars, ", "))
	}

	return cfg, nil
}

// actual update of the DNS record
func updateDNSRecord(ctx context.Context, apiKey, zoneID, recordName, ipAddr, recordType string) (bool, error) {
	listURL := fmt.Sprintf("%s/zones/%s/dns_records?type=%s&name=%s",
		cfAPIBaseURL,
		url.PathEscape(zoneID),
		url.QueryEscape(recordType),
		url.QueryEscape(recordName),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := cfHTTPClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to list DNS records: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return false, fmt.Errorf("list DNS records failed with status: %s", resp.Status)
	}

	var records cfDNSResponse
	if err := json.NewDecoder(resp.Body).Decode(&records); err != nil {
		return false, fmt.Errorf("failed to decode DNS response: %w", err)
	}
	if !records.Success {
		return false, fmt.Errorf("cloudflare list DNS records failed")
	}

	updateData := cfDNSUpdateRequest{
		Type:    recordType,
		Name:    recordName,
		Content: ipAddr,
		TTL:     1,
		Proxied: false,
	}

	var endpoint string
	var method string

	if len(records.Result) == 0 {
		endpoint = fmt.Sprintf("%s/zones/%s/dns_records", cfAPIBaseURL, url.PathEscape(zoneID))
		method = http.MethodPost
	} else {
		existing := records.Result[0]
		if existing.Content == ipAddr {
			return false, nil
		}
		if existing.TTL > 0 {
			updateData.TTL = existing.TTL
		}
		updateData.Proxied = existing.Proxied
		endpoint = fmt.Sprintf("%s/zones/%s/dns_records/%s",
			cfAPIBaseURL,
			url.PathEscape(zoneID),
			url.PathEscape(existing.ID),
		)
		method = http.MethodPut
	}

	jsonData, err := json.Marshal(updateData)
	if err != nil {
		return false, fmt.Errorf("failed to marshal update data: %w", err)
	}

	writeReq, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(jsonData))
	if err != nil {
		return false, err
	}
	writeReq.Header.Set("Authorization", "Bearer "+apiKey)
	writeReq.Header.Set("Content-Type", "application/json")

	writeResp, err := cfHTTPClient.Do(writeReq)
	if err != nil {
		return false, fmt.Errorf("failed to %s DNS record: %w", strings.ToLower(method), err)
	}
	defer writeResp.Body.Close()

	if writeResp.StatusCode >= 400 {
		return false, fmt.Errorf("API request failed with status: %s", writeResp.Status)
	}

	var cfRes cfDNSWriteResponse
	if err := json.NewDecoder(writeResp.Body).Decode(&cfRes); err == nil && !cfRes.Success {
		return false, fmt.Errorf("cloudflare %s DNS record failed", strings.ToLower(method))
	}

	return true, nil
}

func statusHandler(w http.ResponseWriter, st *status) {
	st.mu.RLock()
	snapshot := struct {
		LastUpdated time.Time `json:"last_updated"`
		IPv4        string    `json:"ipv4"`
		IPv6        string    `json:"ipv6"`
		Status      string    `json:"status"`
	}{
		LastUpdated: st.LastUpdated,
		IPv4:        st.IPv4,
		IPv6:        st.IPv6,
		Status:      st.Status,
	}
	st.mu.RUnlock()
	sendJSONResponse(w, snapshot, http.StatusOK)
}

func rootHandler(w http.ResponseWriter, r *http.Request, cfg *config, st *status) {
	if r.URL.Path != "/" {
		log.Printf("Invalid path requested: %s", r.URL.Path)
		http.NotFound(w, r)
		return
	}

	query := r.URL.Query()
	reqData := updateRequest{
		AppKey: query.Get("key"),
		IPv4:   strings.TrimSpace(query.Get("ipv4")),
		IPv6:   strings.TrimSpace(query.Get("ipv6")),
	}

	var ips []string
	if reqData.IPv4 != "" {
		ips = append(ips, fmt.Sprintf("IPv4: %s", reqData.IPv4))
	}
	if reqData.IPv6 != "" {
		ips = append(ips, fmt.Sprintf("IPv6: %s", reqData.IPv6))
	}
	log.Printf("Processing request from %s - %s", r.RemoteAddr, strings.Join(ips, ", "))

	if subtle.ConstantTimeCompare([]byte(reqData.AppKey), []byte(cfg.appKey)) != 1 {
		log.Printf("Error: Invalid application key from %s", r.RemoteAddr)
		sendJSONResponse(w, apiResponse{Status: "error", Message: "Invalid application key"}, http.StatusUnauthorized)
		return
	}

	if reqData.IPv4 == "" && reqData.IPv6 == "" {
		log.Printf("Error: No IP addresses provided")
		sendJSONResponse(w, apiResponse{Status: "error", Message: "At least one IP address (IPv4 or IPv6) is required"}, http.StatusBadRequest)
		return
	}

	if reqData.IPv4 != "" {
		if ip := net.ParseIP(reqData.IPv4); ip == nil || ip.To4() == nil {
			log.Printf("Error: Invalid IPv4 address provided: %s", reqData.IPv4)
			sendJSONResponse(w, apiResponse{Status: "error", Message: "Invalid IPv4 address"}, http.StatusBadRequest)
			return
		}
	}

	if reqData.IPv6 != "" {
		if ip := net.ParseIP(reqData.IPv6); ip == nil || ip.To4() != nil {
			log.Printf("Error: Invalid IPv6 address provided: %s", reqData.IPv6)
			sendJSONResponse(w, apiResponse{Status: "error", Message: "Invalid IPv6 address"}, http.StatusBadRequest)
			return
		}
	}

	var updateErrors []string
	var updatedIPv4, updatedIPv6 string

	if reqData.IPv4 != "" {
		if _, err := updateDNSRecord(r.Context(), cfg.apiKey, cfg.zoneID, cfg.record, reqData.IPv4, "A"); err != nil {
			updateErrors = append(updateErrors, fmt.Sprintf("IPv4: %v", err))
		} else {
			updatedIPv4 = reqData.IPv4
		}
	}

	if reqData.IPv6 != "" {
		if _, err := updateDNSRecord(r.Context(), cfg.apiKey, cfg.zoneID, cfg.record, reqData.IPv6, "AAAA"); err != nil {
			updateErrors = append(updateErrors, fmt.Sprintf("IPv6: %v", err))
		} else {
			updatedIPv6 = reqData.IPv6
		}
	}

	if len(updateErrors) > 0 {
		errMsg := fmt.Sprintf("Failed to update DNS records: %s", strings.Join(updateErrors, "; "))
		log.Printf("Error: %s", errMsg)
		st.Update(updatedIPv4, updatedIPv6, "error")
		sendJSONResponse(w, apiResponse{Status: "error", Message: errMsg}, http.StatusInternalServerError)
		return
	}

	st.Update(updatedIPv4, updatedIPv6, "success")
	sendJSONResponse(w, apiResponse{
		Status:  "success",
		Message: fmt.Sprintf("Updated DNS records - IPv4: %s, IPv6: %s", reqData.IPv4, reqData.IPv6),
	}, http.StatusOK)
}

func sendJSONResponse(w http.ResponseWriter, payload any, statusCode int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

// get current DNS records for initial status, before any updates ran
func getCurrentDNSRecords(ctx context.Context, apiKey, zoneID, recordName string) (string, string, error) {
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records?name=%s",
		cfAPIBaseURL,
		url.PathEscape(zoneID),
		url.QueryEscape(recordName),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := cfHTTPClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("failed to list DNS records: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", "", fmt.Errorf("list DNS records failed with status: %s", resp.Status)
	}

	var records cfDNSResponse
	if err := json.NewDecoder(resp.Body).Decode(&records); err != nil {
		return "", "", fmt.Errorf("failed to decode DNS response: %w", err)
	}
	if !records.Success {
		return "", "", fmt.Errorf("cloudflare list DNS records failed")
	}

	var ipv4, ipv6 string
	for _, record := range records.Result {
		if record.Type == "A" {
			ipv4 = record.Content
		} else if record.Type == "AAAA" {
			ipv6 = record.Content
		}
	}

	return ipv4, ipv6, nil
}
