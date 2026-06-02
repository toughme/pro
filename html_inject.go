package core

import (
	"bytes"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

const (
	InjectLocationHead        = "head"
	InjectLocationBodyTop     = "body_top"
	InjectLocationBodyBottom  = "body_bottom"
)

func normalizeInjectLocation(loc string) string {
	switch strings.ToLower(strings.TrimSpace(loc)) {
	case InjectLocationHead, "head_end":
		return InjectLocationHead
	case InjectLocationBodyTop, "body_start", "body":
		return InjectLocationBodyTop
	default:
		return InjectLocationBodyBottom
	}
}

func injectScriptHTML(nonce string, script string, srcURL string) string {
	attr := ""
	if nonce != "" {
		attr = ` nonce="` + html.EscapeString(nonce) + `"`
	}
	if script != "" {
		return "<script" + attr + ">" + script + "</script>"
	}
	if srcURL != "" {
		return `<script` + attr + ` type="application/javascript" src="` + html.EscapeString(srcURL) + `"></script>`
	}
	return ""
}

func extractScriptNonce(body []byte) string {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	var found string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if found != "" {
			return
		}
		if n.Type == html.ElementNode && n.Data == "script" {
			for _, a := range n.Attr {
				if strings.EqualFold(a.Key, "nonce") && a.Val != "" {
					found = a.Val
					return
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return found
}

func InjectJavascriptAtLocation(body []byte, script string, srcURL string, location string) []byte {
	tag := injectScriptHTML(extractScriptNonce(body), script, srcURL)
	if tag == "" {
		return body
	}

	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return injectJavascriptRegexFallback(body, script, srcURL)
	}

	loc := normalizeInjectLocation(location)
	injected := false

	var inject func(*html.Node)
	inject = func(n *html.Node) {
		if injected {
			return
		}
		if n.Type != html.ElementNode {
			return
		}
		switch loc {
		case InjectLocationHead:
			if n.Data == "head" {
				frag, _ := html.ParseFragment(strings.NewReader(tag), n)
				if len(frag) > 0 {
					n.AppendChild(frag[0])
					injected = true
				}
			}
		case InjectLocationBodyTop:
			if n.Data == "body" {
				frag, _ := html.ParseFragment(strings.NewReader(tag), n)
				for i := len(frag) - 1; i >= 0; i-- {
					n.InsertBefore(frag[i], n.FirstChild)
				}
				injected = true
			}
		default:
			if n.Data == "body" {
				frag, _ := html.ParseFragment(strings.NewReader(tag), n)
				for _, child := range frag {
					n.AppendChild(child)
				}
				injected = true
			}
		}
		for c := n.FirstChild; c != nil && !injected; c = c.NextSibling {
			inject(c)
		}
	}
	inject(doc)

	if !injected {
		return injectJavascriptRegexFallback(body, script, srcURL)
	}

	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return injectJavascriptRegexFallback(body, script, srcURL)
	}
	return buf.Bytes()
}

func injectJavascriptRegexFallback(body []byte, script string, srcURL string) []byte {
	jsNonceRe := regexp.MustCompile(`(?i)<script.*nonce=['"]([^'"]*)`)
	mNonce := jsNonceRe.FindStringSubmatch(string(body))
	jsNonce := ""
	if mNonce != nil {
		jsNonce = ` nonce="` + mNonce[1] + `"`
	}
	re := regexp.MustCompile(`(?i)(<\s*/body\s*>)`)
	var dInject string
	if script != "" {
		dInject = "<script" + jsNonce + ">" + script + "</script>\n${1}"
	} else if srcURL != "" {
		dInject = "<script" + jsNonce + ` type="application/javascript" src="` + srcURL + `"></script>` + "\n${1}"
	} else {
		return body
	}
	return []byte(re.ReplaceAllString(string(body), dInject))
}

func UnescapeCSSCanaryURLs(body []byte) []byte {
	s := string(body)
	if !strings.Contains(s, "url(") {
		return body
	}
	const marker = "url("
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for {
		idx := strings.Index(s[i:], marker)
		if idx < 0 {
			out.WriteString(s[i:])
			break
		}
		idx += i
		out.WriteString(s[i:idx])
		start := idx + len(marker)
		if start >= len(s) {
			out.WriteString(s[idx:])
			break
		}
		quote := byte(0)
		pos := start
		if s[pos] == '\'' || s[pos] == '"' {
			quote = s[pos]
			pos++
		}
		end := pos
		for end < len(s) {
			if quote != 0 {
				if s[end] == quote {
					end++
					break
				}
			} else if s[end] == ')' {
				break
			}
			end++
		}
		if end > len(s) {
			end = len(s)
		}
		chunk := s[pos:end]
		if strings.Contains(chunk, "\\") {
			chunk = strings.ReplaceAll(chunk, "\\/", "/")
			chunk = strings.ReplaceAll(chunk, "\\:", ":")
			chunk = strings.ReplaceAll(chunk, "\\(", "(")
			chunk = strings.ReplaceAll(chunk, "\\)", ")")
		}
		if quote != 0 {
			out.WriteString("url(")
			out.WriteByte(quote)
			out.WriteString(chunk)
		} else {
			out.WriteString("url(")
			out.WriteString(chunk)
		}
		i = end
		if i < len(s) && s[i-1] != ')' && s[i] == ')' {
			out.WriteByte(')')
			i++
		}
	}
	return []byte(out.String())
}
