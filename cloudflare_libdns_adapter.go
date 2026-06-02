package core

import (
	"context"
	"time"

	"github.com/libdns/libdns"
)

// cloudflareLibdnsAdapter bridges CloudflareDNSProvider to certmagic's libdns v0.2 API.
type cloudflareLibdnsAdapter struct {
	provider *CloudflareDNSProvider
}

func newCloudflareLibdnsAdapter(provider *CloudflareDNSProvider) *cloudflareLibdnsAdapter {
	return &cloudflareLibdnsAdapter{provider: provider}
}

func (a *cloudflareLibdnsAdapter) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	_ = ctx
	out := make([]libdns.Record, 0, len(recs))
	for _, rec := range recs {
		ttl := int(rec.TTL / time.Second)
		if ttl == 0 {
			ttl = 60
		}
		dr := &DNSRecord{
			Type:  rec.Type,
			Name:  rec.Name,
			Value: rec.Value,
			TTL:   ttl,
		}
		if err := a.provider.CreateRecord(zone, dr); err != nil {
			return nil, err
		}
		rec.ID = dr.ID
		out = append(out, rec)
	}
	return out, nil
}

func (a *cloudflareLibdnsAdapter) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	_ = ctx
	out := make([]libdns.Record, 0, len(recs))
	for _, rec := range recs {
		if rec.ID == "" {
			continue
		}
		if err := a.provider.DeleteRecord(zone, rec.ID); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}
