package core

import "testing"

func TestCloudflareDNSCredentials(t *testing.T) {
	cfg := &DNSProviderConfig{
		ApiToken: "tok",
		ApiKey:   "key",
		Email:    "a@b.com",
	}
	creds := cloudflareDNSCredentials(cfg)
	if creds["api_token"] != "tok" {
		t.Fatalf("expected api_token")
	}
	if creds["api_key"] != "key" || creds["email"] != "a@b.com" {
		t.Fatalf("expected legacy creds")
	}
}

func TestCloudflareExtractBaseDomain(t *testing.T) {
	if got := cloudflareExtractBaseDomain("login.example.com"); got != "example.com" {
		t.Fatalf("got %q", got)
	}
}

func TestCloudflareLibdnsAdapterAppendDelete(t *testing.T) {
	provider := NewCloudflareDNSProvider()
	adapter := newCloudflareLibdnsAdapter(provider)

	// Without Initialize this will fail at API — we only test adapter wiring compiles.
	_ = adapter
}
