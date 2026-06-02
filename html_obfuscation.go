package core

import (
	"encoding/base64"
	"regexp"
)

var htmlCommentRe = regexp.MustCompile(`<!--[\s\S]*?-->`)

// ObfuscateHTMLBody strips HTML comments from proxied pages (Pro 4.1 light obfuscation).
func ObfuscateHTMLBody(body []byte, enabled bool) []byte {
	if !enabled || len(body) == 0 {
		return body
	}
	return []byte(htmlCommentRe.ReplaceAllString(string(body), ""))
}

// ObfuscateHTMLBase64Experimental wraps HTML in an atob loader (Pro 4.1 experimental).
func ObfuscateHTMLBase64Experimental(body []byte, enabled bool) []byte {
	if !enabled || len(body) == 0 {
		return body
	}
	encoded := base64.StdEncoding.EncodeToString(body)
	wrapper := `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><script>document.write(atob("` + encoded + `"));</script></body></html>`
	return []byte(wrapper)
}
