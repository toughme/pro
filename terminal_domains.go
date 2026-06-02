package core

import (
	"fmt"
	"strings"

	"github.com/kgretzky/evilginx2/log"
)

func (t *Terminal) handleDomains(args []string) error {
	dc := t.cfg.GetDomainsConfig()
	if dc == nil {
		return fmt.Errorf("domains configuration unavailable")
	}

	if len(args) == 0 {
		return fmt.Errorf("usage: domains <view|config|active>")
	}

	switch args[0] {
	case "view":
		log.Info("active DNS provider: %s", dc.Active)
		for name, p := range dc.Providers {
			if p == nil {
				continue
			}
			enabled := "no"
			if p.Enabled {
				enabled = "yes"
			}
			log.Info("  %s (enabled: %s)", name, enabled)
			for k, v := range p.Settings {
				masked := v
				if strings.Contains(k, "secret") || strings.Contains(k, "token") || strings.Contains(k, "key") {
					if len(v) > 4 {
						masked = v[:2] + "..." + v[len(v)-2:]
					} else if v != "" {
						masked = "***"
					}
				}
				log.Info("    %s = %s", k, masked)
			}
		}
		return nil

	case "active":
		if len(args) < 2 {
			return fmt.Errorf("usage: domains active <cloudflare|route53|gandi>")
		}
		name := strings.ToLower(args[1])
		if dc.GetProvider(name) == nil {
			dc.SetProvider(name, make(map[string]string), true)
		} else {
			dc.GetProvider(name).Enabled = true
		}
		t.cfg.SetDomainsActive(name)
		log.Info("active DNS provider set to: %s (restart evilginx to apply ACME DNS-01)", name)
		return nil

	case "config":
		if len(args) < 3 {
			return fmt.Errorf("usage: domains config <cloudflare|route53|gandi> key=value [key=value ...]")
		}
		providerName := strings.ToLower(args[1])
		settings, err := ParseDomainsConfigKV(args[2:])
		if err != nil {
			return err
		}
		dc.SetProvider(providerName, settings, true)
		if dc.Active == "" {
			dc.Active = providerName
		}
		t.cfg.SaveDomains()

		switch providerName {
		case "cloudflare":
			if token, ok := settings["api_token"]; ok {
				t.cfg.SetDNSProviderApiToken(token)
			}
			t.cfg.SetDNSProvider("cloudflare", t.cfg.GetDNSProviderConfig().ApiKey, t.cfg.GetDNSProviderConfig().Email, true, t.cfg.IsWildcardEnabled())
		}

		log.Success("domains: configured provider '%s' (%d settings)", providerName, len(settings))
		log.Info("set active with: domains active %s", providerName)
		return nil

	default:
		return fmt.Errorf("unknown domains command: %s", args[0])
	}
}
