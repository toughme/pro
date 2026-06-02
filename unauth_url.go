package core

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const unauthURLMaxRedirects = 5

// ValidateUnauthURL checks that url is absolute http(s) and optionally follows redirects.
func ValidateUnauthURL(raw string, followRedirects bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("URL must include a host")
	}
	if !followRedirects {
		return nil
	}

	client := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= unauthURLMaxRedirects {
				return fmt.Errorf("stopped after %d redirects", unauthURLMaxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to unsupported scheme: %s", req.URL.Scheme)
			}
			return nil
		},
	}

	req, err := http.NewRequest(http.MethodHead, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "evilginx-unauth-url-check/1.0")

	resp, err := client.Do(req)
	if err != nil {
		// Some targets reject HEAD; retry with GET (body discarded).
		req, err = http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "evilginx-unauth-url-check/1.0")
		resp, err = client.Do(req)
		if err != nil {
			return fmt.Errorf("URL unreachable: %w", err)
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= 400 && resp.StatusCode != 401 && resp.StatusCode != 403 {
		return fmt.Errorf("URL returned HTTP %d", resp.StatusCode)
	}
	final := resp.Request.URL.String()
	if !strings.HasPrefix(final, u.Scheme+"://") {
		return fmt.Errorf("redirect left http(s) scheme")
	}
	return nil
}
