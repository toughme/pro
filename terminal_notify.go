package core

import (
	"fmt"
	"strconv"

	"github.com/kgretzky/evilginx2/log"
)

func (t *Terminal) handleNotify(args []string) error {
	cfg := t.cfg.GetEventNotificationsConfig()
	if cfg == nil {
		return fmt.Errorf("event notifications not configured")
	}

	if len(args) == 0 {
		return t.handleEvents(nil)
	}

	switch args[0] {
	case "enable":
		cfg.Enabled = true
		t.cfg.SetEventNotificationsConfig(cfg)
		t.p.eventNotifier.Configure(cfg)
		log.Info("notify: enabled")
		return nil
	case "disable":
		cfg.Enabled = false
		t.cfg.SetEventNotificationsConfig(cfg)
		t.p.eventNotifier.Configure(cfg)
		log.Info("notify: disabled")
		return nil
	case "test":
		t.p.eventNotifier.Configure(cfg)
		t.p.eventNotifier.Emit(EventSessionCaptured, EventPayload{
			Phishlet:  "test",
			SessionID: 0,
			Username:  "test@example.com",
		})
		log.Info("notify: test notification dispatched")
		return nil
	case "webhook":
		return t.handleNotifyWebhook(cfg, args[1:])
	case "events":
		return t.handleNotifyEvents(cfg, args[1:])
	default:
		return fmt.Errorf("usage: notify [enable|disable|test|webhook|events]")
	}
}

func (t *Terminal) handleNotifyWebhook(cfg *EventNotificationsConfig, args []string) error {
	if len(args) == 0 {
		if len(cfg.Webhooks) == 0 {
			log.Info("no webhooks configured")
			return nil
		}
		for _, wh := range cfg.Webhooks {
			en := "disabled"
			if wh.Enabled {
				en = "enabled"
			}
			log.Info("  %s (%s): %s", wh.Name, en, wh.URL)
		}
		return nil
	}

	switch args[0] {
	case "add":
		if len(args) < 3 {
			return fmt.Errorf("usage: notify webhook add <name> <url>")
		}
		cfg.Webhooks = append(cfg.Webhooks, WebhookConfig{
			Name:    args[1],
			URL:     args[2],
			Enabled: true,
		})
	case "delete":
		if len(args) < 2 {
			return fmt.Errorf("usage: notify webhook delete <name>")
		}
		var kept []WebhookConfig
		for _, wh := range cfg.Webhooks {
			if wh.Name != args[1] {
				kept = append(kept, wh)
			}
		}
		cfg.Webhooks = kept
	case "enable":
		if len(args) < 2 {
			return fmt.Errorf("usage: notify webhook enable <name>")
		}
		for i := range cfg.Webhooks {
			if cfg.Webhooks[i].Name == args[1] {
				cfg.Webhooks[i].Enabled = true
			}
		}
	case "disable":
		if len(args) < 2 {
			return fmt.Errorf("usage: notify webhook disable <name>")
		}
		for i := range cfg.Webhooks {
			if cfg.Webhooks[i].Name == args[1] {
				cfg.Webhooks[i].Enabled = false
			}
		}
	default:
		return fmt.Errorf("usage: notify webhook [add|delete|enable|disable|list]")
	}

	t.cfg.SetEventNotificationsConfig(cfg)
	t.p.eventNotifier.Configure(cfg)
	return nil
}

func (t *Terminal) handleNotifyEvents(cfg *EventNotificationsConfig, args []string) error {
	if len(args) < 2 {
		log.Info("lure_clicked: %s", strconv.FormatBool(cfg.Events.LureClicked))
		log.Info("lure_landed: %s", strconv.FormatBool(cfg.Events.LureLanded))
		log.Info("credential_captured: %s", strconv.FormatBool(cfg.Events.CredentialCaptured))
		log.Info("session_captured: %s", strconv.FormatBool(cfg.Events.SessionCaptured))
		return nil
	}
	val := args[1] == "true" || args[1] == "on" || args[1] == "yes"
	switch args[0] {
	case "lure_clicked":
		cfg.Events.LureClicked = val
	case "lure_landed":
		cfg.Events.LureLanded = val
	case "credential_captured":
		cfg.Events.CredentialCaptured = val
	case "session_captured":
		cfg.Events.SessionCaptured = val
	default:
		return fmt.Errorf("unknown event: %s", args[0])
	}
	t.cfg.SetEventNotificationsConfig(cfg)
	t.p.eventNotifier.Configure(cfg)
	log.Info("notify events: %s = %s", args[0], strconv.FormatBool(val))
	return nil
}
