package verifier

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type dnsCacheEntry struct {
	result    DNSResult
	expiresAt time.Time
}

type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	ttl     time.Duration
}

func newDNSCache(ttl time.Duration) *dnsCache {
	return &dnsCache{
		entries: make(map[string]dnsCacheEntry),
		ttl:     ttl,
	}
}

func (c *dnsCache) get(domain string) (DNSResult, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[domain]
	if !ok || time.Now().After(e.expiresAt) {
		return DNSResult{}, false
	}
	return e.result, true
}

func (c *dnsCache) set(domain string, res DNSResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[domain] = dnsCacheEntry{
		result:    res,
		expiresAt: time.Now().Add(c.ttl),
	}
}

// LookupDNS resolves MX (with RFC 5321 A/AAAA fallback), SPF, DMARC, and mail provider.
func LookupDNS(ctx context.Context, domain string, resolver *net.Resolver) DNSResult {
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	var res DNSResult
	mxs, err := resolver.LookupMX(ctx, domain)
	if err == nil && len(mxs) > 0 {
		sort.Slice(mxs, func(i, j int) bool {
			return mxs[i].Pref < mxs[j].Pref
		})
		for _, mx := range mxs {
			host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			if host != "" && host != "." {
				res.MXRecords = append(res.MXRecords, host)
			}
		}
		res.HasMX = len(res.MXRecords) > 0
	} else {
		// RFC 5321 fallback: if no MX record exists, check A/AAAA records.
		ips, ipErr := resolver.LookupIPAddr(ctx, domain)
		if ipErr == nil && len(ips) > 0 {
			res.HasMX = true
			res.MXRecords = []string{domain}
		} else if err != nil {
			res.LookupErr = err.Error()
		}
	}

	// SPF record check
	if txts, txtErr := resolver.LookupTXT(ctx, domain); txtErr == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
				res.HasSPF = true
				break
			}
		}
	}

	// DMARC record check
	if txts, txtErr := resolver.LookupTXT(ctx, "_dmarc."+domain); txtErr == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
				res.HasDMARC = true
				break
			}
		}
	}

	res.Provider = fingerprintProvider(res.MXRecords)
	return res
}

func fingerprintProvider(mxRecords []string) string {
	joined := strings.ToLower(strings.Join(mxRecords, " "))
	switch {
	case strings.Contains(joined, "google.com") || strings.Contains(joined, "googlemail.com"):
		return "Google Workspace"
	case strings.Contains(joined, "outlook.com") || strings.Contains(joined, "protection.outlook.com"):
		return "Microsoft 365"
	case strings.Contains(joined, "pphosted.com") || strings.Contains(joined, "proofpoint.com"):
		return "Proofpoint"
	case strings.Contains(joined, "mimecast.com"):
		return "Mimecast"
	case strings.Contains(joined, "yahoodns.net"):
		return "Yahoo Mail"
	case strings.Contains(joined, "icloud.com") || strings.Contains(joined, "me.com"):
		return "Apple iCloud"
	case strings.Contains(joined, "protonmail.ch"):
		return "Proton Mail"
	case strings.Contains(joined, "zoho.com") || strings.Contains(joined, "zoho.eu"):
		return "Zoho Mail"
	case strings.Contains(joined, "messagingengine.com"):
		return "Fastmail"
	case strings.Contains(joined, "amazonses.com"):
		return "Amazon SES"
	case strings.Contains(joined, "cloudflare.net"):
		return "Cloudflare Email Routing"
	case strings.Contains(joined, "barracudanetworks.com"):
		return "Barracuda"
	case strings.Contains(joined, "secureserver.net"):
		return "GoDaddy"
	case strings.Contains(joined, "mailgun.org"):
		return "Mailgun"
	case strings.Contains(joined, "sendgrid.net"):
		return "SendGrid"
	default:
		if len(mxRecords) > 0 {
			return "Custom / Self-Hosted"
		}
		return ""
	}
}
