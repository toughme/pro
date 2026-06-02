package core

import (
	"sort"
	"strings"
	"sync"

	"github.com/kgretzky/evilginx2/log"
)

// phishHostResolver maps phishing hostnames to a single phishlet (deterministic on collision).
type phishHostResolver struct {
	phishHosts map[string]string
	origHosts  map[string]string
	mtx        sync.RWMutex
}

func newPhishHostResolver() *phishHostResolver {
	return &phishHostResolver{
		phishHosts: make(map[string]string),
		origHosts:  make(map[string]string),
	}
}

func (c *Config) refreshPhishHostResolver() {
	if c.hostResolver == nil {
		c.hostResolver = newPhishHostResolver()
	}

	phishHosts := make(map[string]string)
	origHosts := make(map[string]string)

	type hostEntry struct {
		host string
		site string
	}
	var phishEntries []hostEntry

	for site, pl := range c.phishlets {
		if pl.isTemplate {
			continue
		}
		phishDomain, ok := c.GetSiteDomain(site)
		if !ok || phishDomain == "" {
			continue
		}
		enabled := c.IsSiteEnabled(site)
		if !enabled {
			continue
		}
		for _, ph := range pl.proxyHosts {
			phishHost := strings.ToLower(combineHost(ph.phish_subdomain, phishDomain))
			phishEntries = append(phishEntries, hostEntry{host: phishHost, site: site})

			origHost := strings.ToLower(combineHost(ph.orig_subdomain, ph.domain))
			if existing, ok := origHosts[origHost]; ok && existing != site {
				log.Warning("phishlets: orig hostname '%s' collision between '%s' and '%s' (using '%s')", origHost, site, existing, pickCollisionWinner(site, existing))
				origHosts[origHost] = pickCollisionWinner(site, existing)
			} else {
				origHosts[origHost] = site
			}
		}
	}

	sort.Slice(phishEntries, func(i, j int) bool {
		if phishEntries[i].host == phishEntries[j].host {
			return phishEntries[i].site < phishEntries[j].site
		}
		return phishEntries[i].host < phishEntries[j].host
	})
	for _, e := range phishEntries {
		if existing, ok := phishHosts[e.host]; ok && existing != e.site {
			log.Warning("phishlets: phish hostname '%s' collision between '%s' and '%s' (using '%s')", e.host, e.site, existing, pickCollisionWinner(e.site, existing))
			phishHosts[e.host] = pickCollisionWinner(e.site, existing)
		} else {
			phishHosts[e.host] = e.site
		}
	}

	for _, l := range c.lures {
		if l.Hostname == "" || !c.IsSiteEnabled(l.Phishlet) {
			continue
		}
		host := strings.ToLower(l.Hostname)
		if existing, ok := phishHosts[host]; ok && existing != l.Phishlet {
			log.Warning("phishlets: lure hostname '%s' collision between '%s' and '%s' (using '%s')", host, l.Phishlet, existing, pickCollisionWinner(l.Phishlet, existing))
			phishHosts[host] = pickCollisionWinner(l.Phishlet, existing)
		} else {
			phishHosts[host] = l.Phishlet
		}
	}

	c.hostResolver.mtx.Lock()
	c.hostResolver.phishHosts = phishHosts
	c.hostResolver.origHosts = origHosts
	c.hostResolver.mtx.Unlock()
}

func pickCollisionWinner(a, b string) string {
	if a < b {
		return a
	}
	return b
}

func (c *Config) ResolvePhishletByPhishHost(hostname string) (*Phishlet, bool) {
	if c.hostResolver == nil {
		c.refreshPhishHostResolver()
	}
	host := strings.ToLower(hostname)
	if host != "" && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}

	c.hostResolver.mtx.RLock()
	site, ok := c.hostResolver.phishHosts[host]
	c.hostResolver.mtx.RUnlock()
	if !ok {
		return nil, false
	}
	pl, err := c.GetPhishlet(site)
	if err != nil || !c.IsSiteEnabled(site) {
		return nil, false
	}
	return pl, true
}

func (c *Config) ResolvePhishletByOrigHost(hostname string) (*Phishlet, bool) {
	if c.hostResolver == nil {
		c.refreshPhishHostResolver()
	}
	host := strings.ToLower(hostname)
	if host != "" && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}

	c.hostResolver.mtx.RLock()
	site, ok := c.hostResolver.origHosts[host]
	c.hostResolver.mtx.RUnlock()
	if !ok {
		return nil, false
	}
	pl, err := c.GetPhishlet(site)
	if err != nil || !c.IsSiteEnabled(site) {
		return nil, false
	}
	return pl, true
}
