package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/kgretzky/evilginx2/log"
)

type Route53DNSProvider struct {
	client *route53.Client
	region string
}

func NewRoute53DNSProvider() *Route53DNSProvider {
	return &Route53DNSProvider{}
}

func RegisterRoute53DNSProvider(registry interface{}) {
	reg, ok := registry.(*DNSProviderRegistry)
	if !ok {
		return
	}
	if err := reg.Register("route53", NewRoute53DNSProvider()); err != nil {
		log.Error("failed to register route53 DNS provider: %v", err)
	}
}

func (r *Route53DNSProvider) Initialize(config map[string]string) error {
	region := config["region"]
	if region == "" {
		region = "us-east-1"
	}
	accessKey := config["access_key_id"]
	secretKey := config["secret_access_key"]
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("route53 requires access_key_id and secret_access_key")
	}
	r.region = region
	r.client = route53.New(route53.Options{
		Region: region,
		Credentials: credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
	})
	log.Info("route53 DNS provider initialized (region: %s)", region)
	return nil
}

func (r *Route53DNSProvider) Name() string {
	return "route53"
}

func (r *Route53DNSProvider) baseDomain(hostname string) string {
	parts := strings.Split(hostname, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return hostname
}

func (r *Route53DNSProvider) GetZoneID(domain string) (string, error) {
	zoneName := r.baseDomain(domain)
	if !strings.HasSuffix(zoneName, ".") {
		zoneName += "."
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := r.client.ListHostedZonesByName(ctx, &route53.ListHostedZonesByNameInput{
		DNSName:  aws.String(zoneName),
		MaxItems: aws.Int32(1),
	})
	if err != nil {
		return "", err
	}
	if len(out.HostedZones) == 0 {
		return "", fmt.Errorf("route53 hosted zone not found for %s", zoneName)
	}
	return *out.HostedZones[0].Id, nil
}

func (r *Route53DNSProvider) changeRecord(action types.ChangeAction, domain string, record *DNSRecord) error {
	zoneID, err := r.GetZoneID(domain)
	if err != nil {
		return err
	}
	name := record.Name
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	ttl := int64(record.TTL)
	if ttl == 0 {
		ttl = 300
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = r.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
		ChangeBatch: &types.ChangeBatch{
			Changes: []types.Change{{
				Action: action,
				ResourceRecordSet: &types.ResourceRecordSet{
					Name:            aws.String(name),
					Type:            types.RRType(record.Type),
					TTL:             aws.Int64(ttl),
					ResourceRecords: []types.ResourceRecord{{Value: aws.String(record.Value)}},
				},
			}},
		},
	})
	if err != nil {
		return err
	}
	log.Info("route53: %s %s %s", action, record.Type, record.Name)
	return nil
}

func (r *Route53DNSProvider) CreateRecord(domain string, record *DNSRecord) error {
	return r.changeRecord(types.ChangeActionCreate, domain, record)
}

func (r *Route53DNSProvider) UpdateRecord(domain string, recordID string, record *DNSRecord) error {
	_ = r.DeleteRecord(domain, recordID)
	return r.CreateRecord(domain, record)
}

func (r *Route53DNSProvider) DeleteRecord(domain string, recordID string) error {
	rec := &DNSRecord{Type: "TXT", Name: recordID, Value: "deleted", TTL: 300}
	return r.changeRecord(types.ChangeActionDelete, domain, rec)
}

func (r *Route53DNSProvider) GetRecords(domain string) ([]*DNSRecord, error) {
	zoneID, err := r.GetZoneID(domain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := r.client.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
	})
	if err != nil {
		return nil, err
	}
	var records []*DNSRecord
	for _, rr := range out.ResourceRecordSets {
		val := ""
		if len(rr.ResourceRecords) > 0 && rr.ResourceRecords[0].Value != nil {
			val = *rr.ResourceRecords[0].Value
		}
		records = append(records, &DNSRecord{
			Type: string(rr.Type),
			Name: aws.ToString(rr.Name),
			Value: val,
			TTL:   int(aws.ToInt64(rr.TTL)),
		})
	}
	return records, nil
}

func (r *Route53DNSProvider) GetRecord(domain string, recordID string) (*DNSRecord, error) {
	recs, err := r.GetRecords(domain)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.Name == recordID || rec.ID == recordID {
			return rec, nil
		}
	}
	return nil, fmt.Errorf("record not found")
}

func (r *Route53DNSProvider) CreateTXTRecord(domain string, name string, value string, ttl int) (string, error) {
	rec := &DNSRecord{Type: "TXT", Name: name, Value: value, TTL: ttl}
	if err := r.CreateRecord(domain, rec); err != nil {
		return "", err
	}
	return name, nil
}

func (r *Route53DNSProvider) DeleteTXTRecord(domain string, recordID string) error {
	recs, err := r.GetRecords(domain)
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if strings.Contains(rec.Name, recordID) && rec.Type == "TXT" {
			return r.changeRecord(types.ChangeActionDelete, domain, rec)
		}
	}
	return fmt.Errorf("TXT record not found: %s", recordID)
}

func route53DNSCredentials(cfg map[string]string) map[string]string {
	return cfg
}
