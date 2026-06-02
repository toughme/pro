package core

import (
	"fmt"

	"github.com/kgretzky/evilginx2/log"
)

func (t *Terminal) handlePuppet(args []string) error {
	ep := t.p.GetEvilpuppet()
	if ep == nil {
		return fmt.Errorf("evilpuppet not available")
	}
	cdp := ep.CDP()
	if cdp == nil {
		return fmt.Errorf("cdp manager not initialized")
	}

	if len(args) == 0 {
		for k, v := range cdp.Status() {
			log.Info("%s: %v", k, v)
		}
		return nil
	}

	switch args[0] {
	case "start":
		if err := ep.StartCDP(); err != nil {
			return err
		}
		log.Success("evilpuppet: CDP started")
		return nil
	case "stop":
		ep.StopCDP()
		log.Info("evilpuppet: CDP stopped")
		return nil
	case "status":
		for k, v := range cdp.Status() {
			log.Info("%s: %v", k, v)
		}
		return nil
	case "launch":
		if len(args) < 2 {
			return fmt.Errorf("usage: puppet launch <url> [proxy_url]")
		}
		proxyURL := ""
		if len(args) >= 3 {
			proxyURL = args[2]
		}
		sid, result, err := cdp.LaunchURL(args[1], proxyURL)
		if err != nil {
			return err
		}
		log.Success("evilpuppet: session %s created for %s", sid, args[1])
		nCookies := 0
		if cl, ok := result["cookies"].([]map[string]string); ok {
			nCookies = len(cl)
		}
		log.Info("title: %v | cookies: %d", result["title"], nCookies)
		return nil
	case "sessions":
		for _, s := range cdp.ListSessions() {
			log.Info("  %s -> %s (started %v)", s["id"], s["url"], s["started_at"])
		}
		return nil
	case "close":
		if len(args) < 2 {
			return fmt.Errorf("usage: puppet close <session_id>")
		}
		return cdp.CloseSession(args[1])
	default:
		return fmt.Errorf("usage: puppet [start|stop|status|launch|sessions|close]")
	}
}
