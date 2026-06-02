package core

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kgretzky/evilginx2/log"
	http_dialer "github.com/mwitkow/go-http-dialer"
	"golang.org/x/net/proxy"
)

type TunnelProxy struct {
	Name     string `mapstructure:"name" json:"name" yaml:"name"`
	Type     string `mapstructure:"type" json:"type" yaml:"type"`
	Address  string `mapstructure:"address" json:"address" yaml:"address"`
	Port     int    `mapstructure:"port" json:"port" yaml:"port"`
	Username string `mapstructure:"username" json:"username" yaml:"username"`
	Password string `mapstructure:"password" json:"password" yaml:"password"`
}

type TunnelProxiesConfig struct {
	GlobalProxy string                  `mapstructure:"global_proxy" json:"global_proxy" yaml:"global_proxy"`
	Proxies     map[string]*TunnelProxy `mapstructure:"proxies" json:"proxies" yaml:"proxies"`
}

type TunnelProxyManager struct {
	cfg *TunnelProxiesConfig
}

func NewTunnelProxyManager() *TunnelProxyManager {
	return &TunnelProxyManager{
		cfg: &TunnelProxiesConfig{
			Proxies: make(map[string]*TunnelProxy),
		},
	}
}

func (m *TunnelProxyManager) Configure(cfg *TunnelProxiesConfig) {
	if cfg == nil {
		m.cfg = &TunnelProxiesConfig{Proxies: make(map[string]*TunnelProxy)}
		return
	}
	if cfg.Proxies == nil {
		cfg.Proxies = make(map[string]*TunnelProxy)
	}
	m.cfg = cfg
}

func (m *TunnelProxyManager) Get(name string) (*TunnelProxy, error) {
	if name == "" {
		return nil, fmt.Errorf("proxy name is empty")
	}
	p, ok := m.cfg.Proxies[name]
	if !ok || p == nil {
		return nil, fmt.Errorf("proxy '%s' not found", name)
	}
	return p, nil
}

func (m *TunnelProxyManager) ResolveForLure(lure *Lure, phishletProxy string) (*TunnelProxy, error) {
	if lure != nil && lure.ProxyName != "" {
		return m.Get(lure.ProxyName)
	}
	if phishletProxy != "" {
		return m.Get(phishletProxy)
	}
	if m.cfg.GlobalProxy != "" {
		return m.Get(m.cfg.GlobalProxy)
	}
	return nil, fmt.Errorf("no proxy configured")
}

func (m *TunnelProxyManager) ApplyToTransport(tr *http.Transport, proxyName string) error {
	if proxyName == "" {
		return nil
	}
	tp, err := m.Get(proxyName)
	if err != nil {
		return err
	}
	return applyProxyDial(tr, tp.Type, tp.Address, tp.Port, tp.Username, tp.Password)
}

func applyProxyDial(tr *http.Transport, ptype string, address string, port int, username string, password string) error {
	ptypes := []string{"http", "https", "socks5", "socks5h"}
	if !stringExists(ptype, ptypes) {
		return fmt.Errorf("invalid proxy type: %s", ptype)
	}
	if address == "" {
		return fmt.Errorf("proxy address can't be empty")
	}
	if port == 0 {
		return fmt.Errorf("proxy port can't be zero")
	}

	u := url.URL{
		Scheme: ptype,
		Host:   address + ":" + strconv.Itoa(port),
	}

	if strings.HasPrefix(ptype, "http") {
		var dproxy *http_dialer.HttpTunnel
		if username != "" {
			dproxy = http_dialer.New(&u, http_dialer.WithProxyAuth(http_dialer.AuthBasic(username, password)))
		} else {
			dproxy = http_dialer.New(&u)
		}
		tr.Dial = dproxy.Dial
		return nil
	}

	if username != "" {
		u.User = url.UserPassword(username, password)
	}
	dproxy, err := proxy.FromURL(&u, nil)
	if err != nil {
		return err
	}
	tr.Dial = dproxy.Dial
	return nil
}

func TestTunnelProxy(tp *TunnelProxy) error {
	tr := &http.Transport{}
	if err := applyProxyDial(tr, tp.Type, tp.Address, tp.Port, tp.Username, tp.Password); err != nil {
		return err
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
	}
	resp, err := client.Get("https://www.google.com/generate_204")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	log.Info("proxy test: connection successful (status %d)", resp.StatusCode)
	return nil
}
