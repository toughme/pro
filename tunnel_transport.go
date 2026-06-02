package core

import (
	"context"
	"net"
	"net/http"
	"time"
)

type tunnelProxyCtxKey struct{}

// TunnelProxyContextKey selects a named tunnel proxy for a single outbound request.
var TunnelProxyContextKey = tunnelProxyCtxKey{}

func WithTunnelProxy(ctx context.Context, proxyName string) context.Context {
	if proxyName == "" {
		return ctx
	}
	return context.WithValue(ctx, TunnelProxyContextKey, proxyName)
}

// InstallTunnelDialer wires per-request tunnel proxy selection into an http.Transport.
func InstallTunnelDialer(tr *http.Transport, mgr *TunnelProxyManager, globalProxy string) {
	if tr == nil || mgr == nil {
		return
	}

	baseDial := tr.DialContext
	if baseDial == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = d.DialContext
	}

	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		proxyName, _ := ctx.Value(TunnelProxyContextKey).(string)
		if proxyName == "" {
			proxyName = globalProxy
		}
		if proxyName == "" {
			return baseDial(ctx, network, addr)
		}

		tp, err := mgr.Get(proxyName)
		if err != nil {
			return baseDial(ctx, network, addr)
		}

		proxyTr := tr.Clone()
		if err := applyProxyDial(proxyTr, tp.Type, tp.Address, tp.Port, tp.Username, tp.Password); err != nil {
			return baseDial(ctx, network, addr)
		}
		if proxyTr.DialContext != nil {
			return proxyTr.DialContext(ctx, network, addr)
		}
		return proxyTr.Dial(network, addr)
	}
}
