package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kgretzky/evilginx2/log"
)

const (
	cloudflareAPIURL = "https://api.cloudflare.com/client/v4"
	cfDefaultTTL     = 300
)

// CloudflareDNSProvider implements DNSProvider for Cloudflare API v4.
type CloudflareDNSProvider struct {
	apiKey    string
	email     string
	apiToken  string
	client    *http.Client
	zoneCache map[string]string
}

type cloudflareZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cloudflareDNSRecord struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Proxied  bool   `json:"proxied"`
	Priority int    `json:"priority,omitempty"`
}

type cloudflareResponse struct {
	Success bool              `json:"success"`
	Errors  []cloudflareError `json:"errors"`
	Result  json.RawMessage   `json:"result"`
}

type cloudflareError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func NewCloudflareDNSProvider() *CloudflareDNSProvider {
	return &CloudflareDNSProvider{
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		zoneCache: make(map[string]string),
	}
}

func RegisterCloudflareDNSProvider(registry interface{}) {
	reg, ok := registry.(*DNSProviderRegistry)
	if !ok {
		return
	}
	provider := NewCloudflareDNSProvider()
	if err := reg.Register("cloudflare", provider); err != nil {
		log.Error("failed to register cloudflare DNS provider: %v", err)
	}
}

func (c *CloudflareDNSProvider) Initialize(config map[string]string) error {
	if token, ok := config["api_token"]; ok && token != "" {
		c.apiToken = token
		log.Info("cloudflare DNS provider initialized with API token")
		return nil
	}

	apiKey, hasKey := config["api_key"]
	email, hasEmail := config["email"]
	if !hasKey || !hasEmail || apiKey == "" || email == "" {
		return fmt.Errorf("cloudflare provider requires either 'api_token' or both 'api_key' and 'email'")
	}

	c.apiKey = apiKey
	c.email = email
	log.Info("cloudflare DNS provider initialized with API key")
	return nil
}

func (c *CloudflareDNSProvider) Name() string {
	return "cloudflare"
}

func (c *CloudflareDNSProvider) makeRequest(method, url string, body interface{}) (*cloudflareResponse, error) {
	var reqBody []byte
	var err error

	if body != nil {
		reqBody, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %v", err)
		}
	}

	req, err := http.NewRequest(method, cloudflareAPIURL+url, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	if c.apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiToken)
	} else {
		req.Header.Set("X-Auth-Email", c.email)
		req.Header.Set("X-Auth-Key", c.apiKey)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	var cfResp cloudflareResponse
	if err := json.Unmarshal(respBody, &cfResp); err != nil {
		return nil, fmt.Errorf("failed to parse response: %v", err)
	}

	if !cfResp.Success {
		if len(cfResp.Errors) > 0 {
			return nil, fmt.Errorf("cloudflare API error: %s", cfResp.Errors[0].Message)
		}
		return nil, fmt.Errorf("cloudflare API error: unknown error")
	}

	return &cfResp, nil
}

func (c *CloudflareDNSProvider) GetZoneID(domain string) (string, error) {
	if zoneID, ok := c.zoneCache[domain]; ok {
		return zoneID, nil
	}

	baseDomain := cloudflareExtractBaseDomain(domain)
	resp, err := c.makeRequest("GET", fmt.Sprintf("/zones?name=%s", baseDomain), nil)
	if err != nil {
		return "", err
	}

	var zones []cloudflareZone
	if err := json.Unmarshal(resp.Result, &zones); err != nil {
		return "", fmt.Errorf("failed to parse zones: %v", err)
	}
	if len(zones) == 0 {
		return "", fmt.Errorf("zone not found for domain: %s", domain)
	}

	zoneID := zones[0].ID
	c.zoneCache[domain] = zoneID
	return zoneID, nil
}

func (c *CloudflareDNSProvider) CreateRecord(domain string, record *DNSRecord) error {
	zoneID, err := c.GetZoneID(domain)
	if err != nil {
		return err
	}

	cfRecord := cloudflareDNSRecord{
		Type:    record.Type,
		Name:    record.Name,
		Content: record.Value,
		TTL:     record.TTL,
		Proxied: false,
	}
	if record.TTL == 0 {
		cfRecord.TTL = cfDefaultTTL
	}

	resp, err := c.makeRequest("POST", fmt.Sprintf("/zones/%s/dns_records", zoneID), cfRecord)
	if err != nil {
		return err
	}

	var result cloudflareDNSRecord
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return fmt.Errorf("failed to parse created record: %v", err)
	}

	record.ID = result.ID
	log.Info("Created DNS record: %s %s -> %s", record.Type, record.Name, record.Value)
	return nil
}

func (c *CloudflareDNSProvider) UpdateRecord(domain string, recordID string, record *DNSRecord) error {
	zoneID, err := c.GetZoneID(domain)
	if err != nil {
		return err
	}

	cfRecord := cloudflareDNSRecord{
		Type:    record.Type,
		Name:    record.Name,
		Content: record.Value,
		TTL:     record.TTL,
		Proxied: false,
	}
	if record.TTL == 0 {
		cfRecord.TTL = cfDefaultTTL
	}

	_, err = c.makeRequest("PUT", fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID), cfRecord)
	if err != nil {
		return err
	}

	log.Info("Updated DNS record: %s %s -> %s", record.Type, record.Name, record.Value)
	return nil
}

func (c *CloudflareDNSProvider) DeleteRecord(domain string, recordID string) error {
	zoneID, err := c.GetZoneID(domain)
	if err != nil {
		return err
	}

	_, err = c.makeRequest("DELETE", fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID), nil)
	if err != nil {
		return err
	}

	log.Info("Deleted DNS record: %s", recordID)
	return nil
}

func (c *CloudflareDNSProvider) GetRecords(domain string) ([]*DNSRecord, error) {
	zoneID, err := c.GetZoneID(domain)
	if err != nil {
		return nil, err
	}

	resp, err := c.makeRequest("GET", fmt.Sprintf("/zones/%s/dns_records", zoneID), nil)
	if err != nil {
		return nil, err
	}

	var cfRecords []cloudflareDNSRecord
	if err := json.Unmarshal(resp.Result, &cfRecords); err != nil {
		return nil, fmt.Errorf("failed to parse records: %v", err)
	}

	records := make([]*DNSRecord, len(cfRecords))
	for i, cfr := range cfRecords {
		records[i] = &DNSRecord{
			Type:  cfr.Type,
			Name:  cfr.Name,
			Value: cfr.Content,
			TTL:   cfr.TTL,
			ID:    cfr.ID,
		}
	}
	return records, nil
}

func (c *CloudflareDNSProvider) GetRecord(domain string, recordID string) (*DNSRecord, error) {
	zoneID, err := c.GetZoneID(domain)
	if err != nil {
		return nil, err
	}

	resp, err := c.makeRequest("GET", fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID), nil)
	if err != nil {
		return nil, err
	}

	var cfRecord cloudflareDNSRecord
	if err := json.Unmarshal(resp.Result, &cfRecord); err != nil {
		return nil, fmt.Errorf("failed to parse record: %v", err)
	}

	return &DNSRecord{
		Type:  cfRecord.Type,
		Name:  cfRecord.Name,
		Value: cfRecord.Content,
		TTL:   cfRecord.TTL,
		ID:    cfRecord.ID,
	}, nil
}

func (c *CloudflareDNSProvider) CreateTXTRecord(domain string, name string, value string, ttl int) (string, error) {
	record := &DNSRecord{
		Type:  "TXT",
		Name:  name,
		Value: value,
		TTL:   ttl,
	}
	if ttl == 0 {
		record.TTL = 60
	}

	if err := c.CreateRecord(domain, record); err != nil {
		return "", err
	}
	return record.ID, nil
}

func (c *CloudflareDNSProvider) DeleteTXTRecord(domain string, recordID string) error {
	return c.DeleteRecord(domain, recordID)
}

func cloudflareExtractBaseDomain(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) >= 2 {
		if len(parts[len(parts)-1]) <= 3 {
			return strings.Join(parts[len(parts)-2:], ".")
		}
		if len(parts) >= 3 {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return hostname
}

func cloudflareDNSCredentials(cfg *DNSProviderConfig) map[string]string {
	creds := make(map[string]string)
	if cfg.ApiToken != "" {
		creds["api_token"] = cfg.ApiToken
	}
	if cfg.ApiKey != "" {
		creds["api_key"] = cfg.ApiKey
	}
	if cfg.Email != "" {
		creds["email"] = cfg.Email
	}
	return creds
}
