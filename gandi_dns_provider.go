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

const gandiAPIBase = "https://api.gandi.net/v5/livedns"

type GandiDNSProvider struct {
	apiToken string
	client   *http.Client
}

type gandiRecord struct {
	RrsetName string   `json:"rrset_name"`
	RrsetType string   `json:"rrset_type"`
	RrsetTTL  int      `json:"rrset_ttl"`
	RrsetValues []string `json:"rrset_values"`
}

func NewGandiDNSProvider() *GandiDNSProvider {
	return &GandiDNSProvider{
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

func RegisterGandiDNSProvider(registry interface{}) {
	reg, ok := registry.(*DNSProviderRegistry)
	if !ok {
		return
	}
	if err := reg.Register("gandi", NewGandiDNSProvider()); err != nil {
		log.Error("failed to register gandi DNS provider: %v", err)
	}
}

func (g *GandiDNSProvider) Initialize(config map[string]string) error {
	token, ok := config["api_token"]
	if !ok || token == "" {
		return fmt.Errorf("gandi provider requires api_token")
	}
	g.apiToken = token
	log.Info("gandi DNS provider initialized")
	return nil
}

func (g *GandiDNSProvider) Name() string {
	return "gandi"
}

func (g *GandiDNSProvider) baseDomain(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return hostname
}

func (g *GandiDNSProvider) request(method, path string, body interface{}) ([]byte, error) {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, gandiAPIBase+path, reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gandi API %d: %s", resp.StatusCode, string(data))
	}
	return data, nil
}

func (g *GandiDNSProvider) GetZoneID(domain string) (string, error) {
	return g.baseDomain(domain), nil
}

func (g *GandiDNSProvider) CreateRecord(domain string, record *DNSRecord) error {
	zone := g.baseDomain(domain)
	name := strings.TrimSuffix(record.Name, "."+zone)
	name = strings.TrimSuffix(name, zone)
	name = strings.Trim(name, ".")
	rec := gandiRecord{
		RrsetName:   name,
		RrsetType:   record.Type,
		RrsetTTL:    record.TTL,
		RrsetValues: []string{record.Value},
	}
	if rec.RrsetTTL == 0 {
		rec.RrsetTTL = 300
	}
	_, err := g.request("POST", "/domains/"+zone+"/records", rec)
	if err != nil {
		return err
	}
	log.Info("gandi: created %s %s", record.Type, record.Name)
	return nil
}

func (g *GandiDNSProvider) UpdateRecord(domain string, recordID string, record *DNSRecord) error {
	return g.CreateRecord(domain, record)
}

func (g *GandiDNSProvider) DeleteRecord(domain string, recordID string) error {
	zone := g.baseDomain(domain)
	_, err := g.request("DELETE", "/domains/"+zone+"/records/"+recordID, nil)
	return err
}

func (g *GandiDNSProvider) GetRecords(domain string) ([]*DNSRecord, error) {
	zone := g.baseDomain(domain)
	data, err := g.request("GET", "/domains/"+zone+"/records", nil)
	if err != nil {
		return nil, err
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	var out []*DNSRecord
	for _, r := range raw {
		rec := &DNSRecord{Type: fmt.Sprintf("%v", r["rrset_type"])}
		if n, ok := r["rrset_name"].(string); ok {
			rec.Name = n
		}
		if vals, ok := r["rrset_values"].([]interface{}); ok && len(vals) > 0 {
			rec.Value = fmt.Sprintf("%v", vals[0])
		}
		out = append(out, rec)
	}
	return out, nil
}

func (g *GandiDNSProvider) GetRecord(domain string, recordID string) (*DNSRecord, error) {
	recs, err := g.GetRecords(domain)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if r.Name == recordID || r.ID == recordID {
			return r, nil
		}
	}
	return nil, fmt.Errorf("record not found")
}

func (g *GandiDNSProvider) CreateTXTRecord(domain string, name string, value string, ttl int) (string, error) {
	rec := &DNSRecord{Type: "TXT", Name: name, Value: value, TTL: ttl}
	if err := g.CreateRecord(domain, rec); err != nil {
		return "", err
	}
	return name, nil
}

func (g *GandiDNSProvider) DeleteTXTRecord(domain string, recordID string) error {
	return g.DeleteRecord(domain, recordID)
}

func gandiDNSCredentials(cfg map[string]string) map[string]string {
	return cfg
}
