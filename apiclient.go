package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ApiClient is a minimal HTTP client for the local Evilginx REST API.
type ApiClient struct {
	BaseURL string
	ApiKey  string
	Client  *http.Client
}

func NewApiClient(baseURL, apiKey string) *ApiClient {
	return &ApiClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		ApiKey:  apiKey,
		Client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *ApiClient) do(method, path string, body io.Reader) ([]byte, int, error) {
	req, err := http.NewRequest(method, c.BaseURL+path, body)
	if err != nil {
		return nil, 0, err
	}
	if c.ApiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.ApiKey)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return data, resp.StatusCode, err
}

func (c *ApiClient) Health() (map[string]interface{}, error) {
	data, code, err := c.do(http.MethodGet, "/api/v1/health", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("health: HTTP %d: %s", code, string(data))
	}
	var out map[string]interface{}
	return out, json.Unmarshal(data, &out)
}

func (c *ApiClient) ListSessions() ([]byte, error) {
	data, code, err := c.do(http.MethodGet, "/api/v1/sessions", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("sessions: HTTP %d: %s", code, string(data))
	}
	return data, nil
}
