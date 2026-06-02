package core

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type RewriteURLTrigger struct {
	Domains []string
	Paths   []*regexp.Regexp
}

type RewriteURLQuery struct {
	Key   string
	Value string
}

type RewriteURLRule struct {
	Trigger     RewriteURLTrigger
	RewritePath string
	Query       []RewriteURLQuery
	ExcludeKeys []string
}

type URLRewriteManager struct {
	rules  map[string][]RewriteURLRule
	cache  map[string]string
	cacheR map[string]string
	mtx    sync.RWMutex
}

func NewURLRewriteManager() *URLRewriteManager {
	return &URLRewriteManager{
		rules:  make(map[string][]RewriteURLRule),
		cache:  make(map[string]string),
		cacheR: make(map[string]string),
	}
}

func (m *URLRewriteManager) SetPhishletRules(phishlet string, rules []RewriteURLRule) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	if len(rules) == 0 {
		delete(m.rules, phishlet)
		return
	}
	m.rules[phishlet] = rules
}

func (m *URLRewriteManager) matchTrigger(rule RewriteURLRule, host string, path string) bool {
	host = strings.ToLower(host)
	domainOk := false
	for _, d := range rule.Trigger.Domains {
		if strings.ToLower(d) == host {
			domainOk = true
			break
		}
	}
	if !domainOk {
		return false
	}
	for _, p := range rule.Trigger.Paths {
		if p.MatchString(path) {
			return true
		}
	}
	return false
}

func (m *URLRewriteManager) genRewriteID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return strconv.FormatUint(uint64(b[0])<<24|uint64(b[1])<<16|uint64(b[2])<<8|uint64(b[3]), 10)
}

func (m *URLRewriteManager) TryRedirect(phishlet string, origHost string, u *url.URL, phishHost string) (*http.Response, bool) {
	m.mtx.RLock()
	rules := m.rules[phishlet]
	m.mtx.RUnlock()
	if len(rules) == 0 {
		return nil, false
	}

	path := u.Path
	if path == "" {
		path = "/"
	}

	for _, rule := range rules {
		if !m.matchTrigger(rule, origHost, path) {
			continue
		}

		q := u.Query()
		rewriteID := m.genRewriteID()
		newQ := url.Values{}

		for _, eq := range rule.ExcludeKeys {
			if v, ok := q[eq]; ok {
				newQ[eq] = v
			}
		}
		for _, rq := range rule.Query {
			val := rq.Value
			val = strings.ReplaceAll(val, "{id}", rewriteID)
			newQ.Set(rq.Key, val)
		}

		newPath := rule.RewritePath
		if newPath == "" {
			newPath = path
		}

		rewritten := &url.URL{
			Scheme:   u.Scheme,
			Host:     phishHost,
			Path:     newPath,
			RawQuery: newQ.Encode(),
		}

		origKey := rewritten.Host + rewritten.Path + "?" + rewritten.RawQuery
		m.mtx.Lock()
		origURI := u.EscapedPath()
		if u.RawQuery != "" {
			origURI += "?" + u.RawQuery
		}
		m.cache[origKey] = u.Scheme + "://" + origHost + origURI
		m.cacheR[m.cache[origKey]] = origKey
		m.mtx.Unlock()

		resp := &http.Response{
			StatusCode: http.StatusFound,
			Header:     make(http.Header),
			Body:       http.NoBody,
		}
		resp.Header.Set("Location", rewritten.String())
		return resp, true
	}
	return nil, false
}

func (m *URLRewriteManager) ResolveForwarded(phishlet string, u *url.URL) (string, bool) {
	key := u.Host + u.Path
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	m.mtx.RLock()
	orig, ok := m.cache[key]
	m.mtx.RUnlock()
	if !ok {
		return "", false
	}
	return orig, true
}

func (m *URLRewriteManager) ClearPhishlet(phishlet string) {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	delete(m.rules, phishlet)
}

func parseRewriteURLRules(cfg []ConfigRewriteURL) ([]RewriteURLRule, error) {
	var rules []RewriteURLRule
	for _, c := range cfg {
		if c.Trigger == nil || c.Rewrite == nil {
			return nil, fmt.Errorf("rewrite_urls: missing trigger or rewrite section")
		}
		if c.Trigger.Domains == nil || len(*c.Trigger.Domains) == 0 {
			return nil, fmt.Errorf("rewrite_urls: missing trigger domains")
		}
		if c.Trigger.Paths == nil || len(*c.Trigger.Paths) == 0 {
			return nil, fmt.Errorf("rewrite_urls: missing trigger paths")
		}
		rule := RewriteURLRule{
			Trigger: RewriteURLTrigger{
				Domains: *c.Trigger.Domains,
			},
			RewritePath: "",
			ExcludeKeys: []string{},
		}
		if c.Rewrite.Path != nil {
			rule.RewritePath = *c.Rewrite.Path
		}
		if c.Rewrite.ExcludeKeys != nil {
			rule.ExcludeKeys = *c.Rewrite.ExcludeKeys
		}
		for _, p := range *c.Trigger.Paths {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("rewrite_urls: invalid path regexp: %v", err)
			}
			rule.Trigger.Paths = append(rule.Trigger.Paths, re)
		}
		hasID := false
		if c.Rewrite.Query != nil {
			for _, q := range *c.Rewrite.Query {
				if q.Key == nil || q.Value == nil {
					return nil, fmt.Errorf("rewrite_urls: query key/value required")
				}
				if strings.Contains(*q.Value, "{id}") {
					hasID = true
				}
				rule.Query = append(rule.Query, RewriteURLQuery{Key: *q.Key, Value: *q.Value})
			}
		}
		if len(rule.Query) > 0 && !hasID {
			return nil, fmt.Errorf("rewrite_urls: at least one query value must contain {id} placeholder")
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
