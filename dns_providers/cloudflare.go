package dns_providers

import "github.com/kgretzky/evilginx2/core"

// Register registers the Cloudflare DNS provider with a core DNSProviderRegistry.
func Register(registry interface{}) {
	core.RegisterCloudflareDNSProvider(registry)
}
