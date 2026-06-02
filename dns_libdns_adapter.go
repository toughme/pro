package core

import (
	"context"
	"time"

	"github.com/libdns/libdns"
)

// dnsLibdnsAdapter bridges any DNSProvider to certmagic's libdns API.
type dnsLibdnsAdapter struct {
	provider DNSProvider
}

func newDNSLibdnsAdapter(provider DNSProvider) *dnsLibdnsAdapter {
	return &dnsLibdnsAdapter{provider: provider}
}

func (a *dnsLibdnsAdapter) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	_ = ctx
	out := make([]libdns.Record, 0, len(recs))
	for _, rec := range recs {
		ttl := int(rec.TTL / time.Second)
		if ttl == 0 {
			ttl = 60
		}
		id, err := a.provider.CreateTXTRecord(zone, rec.Name, rec.Value, ttl)
		if err != nil {
			return nil, err
		}
		rec.ID = id
		out = append(out, rec)
	}
	return out, nil
}

func (a *dnsLibdnsAdapter) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	_ = ctx
	out := make([]libdns.Record, 0, len(recs))
	for _, rec := range recs {
		if rec.ID == "" {
			continue
		}
		if err := a.provider.DeleteTXTRecord(zone, rec.ID); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}
