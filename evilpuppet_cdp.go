package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/kgretzky/evilginx2/log"
)

// PuppetCDPManager runs headless Chromium instances via Chrome DevTools Protocol.
type PuppetCDPManager struct {
	cfg        *EvilpuppetConfig
	mu         sync.Mutex
	allocCtx   context.Context
	allocCancel context.CancelFunc
	running    bool
	sessions   map[string]*puppetSession
}

type puppetSession struct {
	ID        string
	URL       string
	StartedAt time.Time
	ctx       context.Context
	cancel    context.CancelFunc
}

func NewPuppetCDPManager(cfg *EvilpuppetConfig) *PuppetCDPManager {
	return &PuppetCDPManager{
		cfg:      cfg,
		sessions: make(map[string]*puppetSession),
	}
}

func (m *PuppetCDPManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *PuppetCDPManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return nil
	}
	if m.cfg == nil {
		return fmt.Errorf("evilpuppet not configured")
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", m.cfg.Headless),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
		chromedp.Flag("ignore-certificate-errors", true),
	)
	if m.cfg.ChromePath != "" {
		opts = append(opts, chromedp.ExecPath(m.cfg.ChromePath))
	}
	if m.cfg.UserDataDir != "" {
		_ = os.MkdirAll(m.cfg.UserDataDir, 0700)
		opts = append(opts, chromedp.UserDataDir(m.cfg.UserDataDir))
	} else {
		base := filepath.Join(os.TempDir(), "evilginx-puppet")
		_ = os.MkdirAll(base, 0700)
		opts = append(opts, chromedp.UserDataDir(base))
	}

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	m.allocCtx = allocCtx
	m.allocCancel = cancel
	m.running = true
	log.Success("evilpuppet: CDP browser pool started (headless=%v)", m.cfg.Headless)
	return nil
}

func (m *PuppetCDPManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.cancel != nil {
			s.cancel()
		}
		delete(m.sessions, id)
	}
	if m.allocCancel != nil {
		m.allocCancel()
		m.allocCancel = nil
	}
	m.running = false
	log.Info("evilpuppet: CDP browser pool stopped")
}

func (m *PuppetCDPManager) LaunchURL(url string, proxyURL string) (string, map[string]interface{}, error) {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		if err := m.Start(); err != nil {
			return "", nil, err
		}
		m.mu.Lock()
	}
	if m.cfg.MaxBrowsers > 0 && len(m.sessions) >= m.cfg.MaxBrowsers {
		m.mu.Unlock()
		return "", nil, fmt.Errorf("max browsers (%d) reached", m.cfg.MaxBrowsers)
	}
	m.mu.Unlock()

	ctx, cancel := chromedp.NewContext(m.allocCtx)
	sid := GenRandomString(12)
	ps := &puppetSession{
		ID:        sid,
		URL:       url,
		StartedAt: time.Now(),
		ctx:       ctx,
		cancel:    cancel,
	}

	opts := []chromedp.Action{
		network.Enable(),
		chromedp.Navigate(url),
		chromedp.Sleep(2 * time.Second),
	}

	if proxyURL != "" {
		opts = append([]chromedp.Action{
			network.SetExtraHTTPHeaders(network.Headers(map[string]interface{}{
				"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			})),
		}, opts...)
	}

	var cookies []*network.Cookie
	var title string
	err := chromedp.Run(ctx,
		append(opts,
			chromedp.Title(&title),
			chromedp.ActionFunc(func(c context.Context) error {
				var err error
				cookies, err = network.GetCookies().Do(c)
				return err
			}),
		)...,
	)
	if err != nil {
		cancel()
		return "", nil, fmt.Errorf("cdp navigate: %w", err)
	}

	cookieList := make([]map[string]string, 0, len(cookies))
	for _, ck := range cookies {
		cookieList = append(cookieList, map[string]string{
			"name":   ck.Name,
			"value":  ck.Value,
			"domain": ck.Domain,
			"path":   ck.Path,
		})
	}
	result := map[string]interface{}{
		"url":     url,
		"title":   title,
		"cookies": cookieList,
	}

	m.mu.Lock()
	m.sessions[sid] = ps
	m.mu.Unlock()

	go func() {
		time.Sleep(time.Duration(m.cfg.SessionTTL) * time.Second)
		m.CloseSession(sid)
	}()

	return sid, result, nil
}

func (m *PuppetCDPManager) CloseSession(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return fmt.Errorf("puppet session not found: %s", id)
	}
	if s.cancel != nil {
		s.cancel()
	}
	delete(m.sessions, id)
	return nil
}

func (m *PuppetCDPManager) ListSessions() []map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]map[string]interface{}, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, map[string]interface{}{
			"id":         s.ID,
			"url":        s.URL,
			"started_at": s.StartedAt.Unix(),
		})
	}
	return out
}

func (m *PuppetCDPManager) Status() map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	chrome := m.cfg.ChromePath
	if chrome == "" {
		chrome = "auto-detect (chromium/google-chrome)"
	}
	return map[string]interface{}{
		"running":      m.running,
		"headless":     m.cfg.Headless,
		"chrome_path":  chrome,
		"sessions":     len(m.sessions),
		"max_browsers": m.cfg.MaxBrowsers,
	}
}

func (m *PuppetCDPManager) ExportSessionJSON(id string) (string, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("session not found")
	}
	b, err := json.Marshal(map[string]interface{}{
		"id":  s.ID,
		"url": s.URL,
	})
	return string(b), err
}
