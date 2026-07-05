// Package dnsrecon performs deep DNS reconnaissance including all record types,
// zone transfer attempts, and SPF/DMARC/DKIM extraction.
package dnsrecon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"the_almighty/internal/logger"
)

type Record struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   string `json:"ttl,omitempty"`
}

type Result struct {
	Domain         string   `json:"domain"`
	ARecords       []Record `json:"a_records,omitempty"`
	AAAARecords    []Record `json:"aaaa_records,omitempty"`
	MXRecords      []Record `json:"mx_records,omitempty"`
	NSRecords      []Record `json:"ns_records,omitempty"`
	TXTRecords     []Record `json:"txt_records,omitempty"`
	CNAMERecords   []Record `json:"cname_records,omitempty"`
	SOARecords     []Record `json:"soa_records,omitempty"`
	SRVRecords     []Record `json:"srv_records,omitempty"`
	PTRRecords     []Record `json:"ptr_records,omitempty"`
	SPFRecord      string   `json:"spf_record,omitempty"`
	DMARCRecord    string   `json:"dmarc_record,omitempty"`
	DKIMRecord     string   `json:"dkim_record,omitempty"`
	ZoneTransfer   []string `json:"zone_transfer,omitempty"`
	ZoneTransferOK bool     `json:"zone_transfer_ok"`
}

var resolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, "udp", "8.8.8.8:53")
	},
}

func Run(ctx context.Context, domain string) *Result {
	logger.Info("dnsrecon: deep DNS analysis for %s", domain)
	result := &Result{Domain: domain}
	var mu sync.Mutex
	var wg sync.WaitGroup

	// A records
	wg.Add(1)
	go func() {
		defer wg.Done()
		ips, err := resolver.LookupHost(ctx, domain)
		if err == nil {
			mu.Lock()
			for _, ip := range ips {
				if strings.Contains(ip, ":") {
					result.AAAARecords = append(result.AAAARecords, Record{Type: "AAAA", Name: domain, Value: ip})
				} else {
					result.ARecords = append(result.ARecords, Record{Type: "A", Name: domain, Value: ip})
				}
			}
			mu.Unlock()
		}
	}()

	// MX records
	wg.Add(1)
	go func() {
		defer wg.Done()
		mxs, err := resolver.LookupMX(ctx, domain)
		if err == nil {
			mu.Lock()
			for _, mx := range mxs {
				result.MXRecords = append(result.MXRecords, Record{
					Type:  "MX",
					Name:  domain,
					Value: fmt.Sprintf("%s (priority: %d)", mx.Host, mx.Pref),
				})
			}
			mu.Unlock()
		}
	}()

	// NS records
	wg.Add(1)
	go func() {
		defer wg.Done()
		nss, err := resolver.LookupNS(ctx, domain)
		if err == nil {
			mu.Lock()
			for _, ns := range nss {
				result.NSRecords = append(result.NSRecords, Record{Type: "NS", Name: domain, Value: ns.Host})
			}
			mu.Unlock()
		}
	}()

	// TXT records (incl. SPF, DMARC)
	wg.Add(1)
	go func() {
		defer wg.Done()
		txts, err := resolver.LookupTXT(ctx, domain)
		if err == nil {
			mu.Lock()
			for _, txt := range txts {
				result.TXTRecords = append(result.TXTRecords, Record{Type: "TXT", Name: domain, Value: txt})
				lower := strings.ToLower(txt)
				if strings.HasPrefix(lower, "v=spf1") {
					result.SPFRecord = txt
				}
			}
			mu.Unlock()
		}
		// DMARC
		dmarcTxts, err := resolver.LookupTXT(ctx, "_dmarc."+domain)
		if err == nil {
			mu.Lock()
			for _, txt := range dmarcTxts {
				result.TXTRecords = append(result.TXTRecords, Record{Type: "TXT", Name: "_dmarc." + domain, Value: txt})
				if strings.Contains(strings.ToLower(txt), "v=dmarc1") {
					result.DMARCRecord = txt
				}
			}
			mu.Unlock()
		}
		// DKIM (common selectors)
		for _, sel := range []string{"default", "google", "selector1", "selector2", "k1", "mail", "dkim"} {
			dkimHost := sel + "._domainkey." + domain
			dkimTxts, err := resolver.LookupTXT(ctx, dkimHost)
			if err == nil && len(dkimTxts) > 0 {
				mu.Lock()
				for _, txt := range dkimTxts {
					result.TXTRecords = append(result.TXTRecords, Record{Type: "TXT", Name: dkimHost, Value: txt})
					if strings.Contains(strings.ToLower(txt), "v=dkim1") {
						result.DKIMRecord = txt
					}
				}
				mu.Unlock()
				break
			}
		}
	}()

	// CNAME
	wg.Add(1)
	go func() {
		defer wg.Done()
		cname, err := resolver.LookupCNAME(ctx, domain)
		if err == nil && cname != "" && cname != domain+"." {
			mu.Lock()
			result.CNAMERecords = append(result.CNAMERecords, Record{Type: "CNAME", Name: domain, Value: cname})
			mu.Unlock()
		}
	}()

	// SRV records for common services
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvServices := []string{
			"_sip._tcp", "_sips._tcp", "_xmpp-server._tcp", "_xmpp-client._tcp",
			"_ldap._tcp", "_kerberos._tcp", "_http._tcp", "_https._tcp",
			"_autodiscover._tcp", "_imaps._tcp", "_submission._tcp",
		}
		for _, svc := range srvServices {
			_, addrs, err := resolver.LookupSRV(ctx, "", "", svc+"."+domain)
			if err == nil && len(addrs) > 0 {
				mu.Lock()
				for _, addr := range addrs {
					result.SRVRecords = append(result.SRVRecords, Record{
						Type:  "SRV",
						Name:  svc + "." + domain,
						Value: fmt.Sprintf("%s:%d (priority:%d weight:%d)", addr.Target, addr.Port, addr.Priority, addr.Weight),
					})
				}
				mu.Unlock()
			}
		}
	}()

	// PTR records (reverse lookup for A records)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ips, err := resolver.LookupHost(ctx, domain)
		if err != nil || len(ips) == 0 {
			return
		}
		for _, ip := range ips {
			if strings.Contains(ip, ":") {
				continue
			}
			names, err := resolver.LookupAddr(ctx, ip)
			if err == nil {
				mu.Lock()
				for _, name := range names {
					result.PTRRecords = append(result.PTRRecords, Record{Type: "PTR", Name: ip, Value: name})
				}
				mu.Unlock()
			}
		}
	}()

	// Zone transfer attempt
	wg.Add(1)
	go func() {
		defer wg.Done()
		nss, err := resolver.LookupNS(ctx, domain)
		if err != nil || len(nss) == 0 {
			return
		}
		for _, ns := range nss {
			if domains := attemptZoneTransfer(ctx, ns.Host, domain); len(domains) > 0 {
				mu.Lock()
				result.ZoneTransfer = append(result.ZoneTransfer, domains...)
				result.ZoneTransferOK = true
				mu.Unlock()
				logger.Info("dnsrecon: ZONE TRANSFER SUCCEEDED on %s for %s — %d records!", ns.Host, domain, len(domains))
				break
			}
		}
	}()

	wg.Wait()

	total := len(result.ARecords) + len(result.AAAARecords) + len(result.MXRecords) +
		len(result.NSRecords) + len(result.TXTRecords) + len(result.CNAMERecords) +
		len(result.SOARecords) + len(result.SRVRecords) + len(result.PTRRecords)
	logger.Info("dnsrecon: %s — %d total records, zone_transfer=%v", domain, total, result.ZoneTransferOK)
	return result
}

// attemptZoneTransfer tries an AXFR query against a nameserver.
// We do a raw TCP connection to port 53, which is what dig axfr does.
func attemptZoneTransfer(ctx context.Context, ns, domain string) []string {
	ns = strings.TrimSuffix(ns, ".")
	addr := ns + ":53"

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Build a minimal AXFR DNS query
	query := buildAXFRQuery(domain)
	// TCP DNS: prefix with 2-byte length
	lenBuf := []byte{byte(len(query) >> 8), byte(len(query))}
	if _, err := conn.Write(lenBuf); err != nil {
		return nil
	}
	if _, err := conn.Write(query); err != nil {
		return nil
	}

	// Read response — if we get data back with answer records, zone transfer worked
	respLenBuf := make([]byte, 2)
	if _, err := conn.Read(respLenBuf); err != nil {
		return nil
	}
	respLen := int(respLenBuf[0])<<8 | int(respLenBuf[1])
	if respLen < 12 || respLen > 65535 {
		return nil
	}
	resp := make([]byte, respLen)
	total := 0
	for total < respLen {
		n, err := conn.Read(resp[total:])
		if err != nil {
			break
		}
		total += n
	}

	// Check RCODE in header (bits 12-15 of flags)
	if total < 12 {
		return nil
	}
	rcode := resp[3] & 0x0F
	if rcode != 0 {
		return nil // refused / not-implemented / error
	}

	// Answer count
	ancount := int(resp[6])<<8 | int(resp[7])
	if ancount > 0 {
		logger.Info("dnsrecon: AXFR on %s returned %d answer records", ns, ancount)
		return []string{fmt.Sprintf("Zone transfer successful on %s — %d records", ns, ancount)}
	}
	return nil
}

// buildAXFRQuery builds a raw DNS AXFR query packet.
func buildAXFRQuery(domain string) []byte {
	var buf []byte
	// Transaction ID
	buf = append(buf, 0x00, 0x01)
	// Flags: standard query
	buf = append(buf, 0x00, 0x00)
	// Questions: 1, no answers/authority/additional
	buf = append(buf, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	// QNAME
	for _, label := range strings.Split(domain, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00) // root
	// QTYPE = AXFR (252)
	buf = append(buf, 0x00, 0xFC)
	// QCLASS = IN (1)
	buf = append(buf, 0x00, 0x01)
	return buf
}
