package core

import (
	"net/http/httptest"
	"testing"
)

func TestRequestBasedSandboxDetection(t *testing.T) {
	sd := NewSandboxDetector(&SandboxDetectionConfig{
		Enabled:              true,
		ServerSideChecks:     true,
		HostEnvironmentChecks: false,
		DetectionThreshold:   0.5,
		ActionOnDetection:    "block",
	}, nil)

	req := httptest.NewRequest("GET", "http://example.com/", nil)
	req.Header.Set("User-Agent", "python-requests/2.28")

	result := sd.Detect(req, "1.2.3.4")
	if !result.IsSandbox {
		t.Fatalf("expected automation UA to be flagged")
	}
}
