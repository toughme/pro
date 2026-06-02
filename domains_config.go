package core

import (
	"fmt"
	"strings"

	"github.com/kgretzky/evilginx2/log"
)

// DomainsProviderConfig stores credentials for an external DNS provider (Pro-style).
type DomainsProviderConfig struct {
	Enabled  bool              `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
	Settings map[string]string `mapstructure:"settings" json:"settings" yaml:"settings"`
}

type DomainsConfig struct {
	Active    string                           `mapstructure:"active" json:"active" yaml:"active"`
	Providers map[string]*DomainsProviderConfig `mapstructure:"providers" json:"providers" yaml:"providers"`
}

func NewDomainsConfig() *DomainsConfig {
	return &DomainsConfig{
		Providers: make(map[string]*DomainsProviderConfig),
	}
}

func (d *DomainsConfig) GetProvider(name string) *DomainsProviderConfig {
	if d == nil || d.Providers == nil {
		return nil
	}
	return d.Providers[name]
}

func (d *DomainsConfig) SetProvider(name string, settings map[string]string, enabled bool) {
	if d.Providers == nil {
		d.Providers = make(map[string]*DomainsProviderConfig)
	}
	d.Providers[name] = &DomainsProviderConfig{
		Enabled:  enabled,
		Settings: settings,
	}
}

func ParseDomainsConfigKV(args []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, arg := range args {
		parts := strings.SplitN(arg, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid key=value: %s", arg)
		}
		out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return out, nil
}

func providerCredentialsFromDomains(name string, dc *DomainsProviderConfig) map[string]string {
	if dc == nil || dc.Settings == nil {
		return nil
	}
	creds := make(map[string]string)
	for k, v := range dc.Settings {
		creds[k] = v
	}
	return creds
}

func (m *DNSProviderManager) ConfigureProviderFromDomains(name string, dc *DomainsProviderConfig, baseDomain string) error {
	if dc == nil || !dc.Enabled {
		return nil
	}
	provider, err := m.registry.Get(name)
	if err != nil {
		return err
	}
	creds := providerCredentialsFromDomains(name, dc)
	if creds == nil {
		return fmt.Errorf("no credentials for provider %s", name)
	}
	if err := provider.Initialize(creds); err != nil {
		return err
	}
	if baseDomain != "" {
		if err := m.SetProviderForDomain(baseDomain, name); err != nil {
			return err
		}
	}
	log.Success("domains: provider '%s' configured for %s", name, baseDomain)
	return nil
}
