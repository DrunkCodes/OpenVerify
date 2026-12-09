package verifier

import "time"

// Verdict represents the final deliverability classification for an email address.
type Verdict string

const (
	VerdictDeliverable   Verdict = "deliverable"
	VerdictRisky         Verdict = "risky"
	VerdictUndeliverable Verdict = "undeliverable"
	VerdictUnknown       Verdict = "unknown"
)

// Options configures how the verifier performs DNS, SMTP, and bulk checks.
type Options struct {
	// EnableSMTP performs live SMTP RCPT TO verification (port 25).
	EnableSMTP bool
	// EnableCatchAll probes a random nonexistent mailbox to detect accept-all servers.
	EnableCatchAll bool
	// EnableDNSChecks checks MX, SPF, and DMARC records.
	EnableDNSChecks bool
	// FromEmail is the envelope sender used in MAIL FROM during SMTP verification.
	FromEmail string
	// HelloDomain is the domain sent in EHLO/HELO.
	HelloDomain string
	// Timeout is the per-connection network timeout for DNS and SMTP.
	Timeout time.Duration
	// ProxyURL is an optional SOCKS5 proxy URL (e.g. socks5://user:pass@host:1080)
	// for routing SMTP traffic when local outbound port 25 is blocked.
	ProxyURL string
	// Concurrency controls how many emails are verified in parallel during bulk runs.
	Concurrency int
	// PerDomainConcurrency limits simultaneous SMTP connections to the same domain.
	PerDomainConcurrency int
	// SMTPPort overrides port 25 (primarily useful for testing or custom relays).
	SMTPPort int
}

// DefaultOptions returns production-ready verification defaults.
func DefaultOptions() Options {
	return Options{
		EnableSMTP:           true,
		EnableCatchAll:       true,
		EnableDNSChecks:      true,
		FromEmail:            "verify@openverify.local",
		HelloDomain:          "openverify.local",
		Timeout:              10 * time.Second,
		Concurrency:          20,
		PerDomainConcurrency: 2,
		SMTPPort:             25,
	}
}

// SyntaxResult captures RFC 5322 syntax validation and typo suggestions.
type SyntaxResult struct {
	Valid      bool   `json:"valid"`
	Username   string `json:"username,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// DNSResult captures MX, SPF, DMARC, and mail-provider fingerprinting.
type DNSResult struct {
	HasMX      bool     `json:"has_mx"`
	MXRecords  []string `json:"mx_records,omitempty"`
	HasSPF     bool     `json:"has_spf"`
	HasDMARC   bool     `json:"has_dmarc"`
	Provider   string   `json:"provider,omitempty"`
	LookupErr  string   `json:"lookup_error,omitempty"`
}

// SMTPResult captures the outcome of the live SMTP handshake and catch-all probe.
type SMTPResult struct {
	Attempted      bool   `json:"attempted"`
	Connected      bool   `json:"connected"`
	Deliverable    bool   `json:"deliverable"`
	CatchAll       bool   `json:"catch_all"`
	Greylisted     bool   `json:"greylisted"`
	MailboxFull    bool   `json:"mailbox_full"`
	Disabled       bool   `json:"disabled"`
	Port25Blocked  bool   `json:"port_25_blocked,omitempty"`
	Host           string `json:"host,omitempty"`
	Code           int    `json:"code,omitempty"`
	Message        string `json:"message,omitempty"`
	UsedTLS        bool   `json:"used_tls"`
}

// Result is the full verification report for a single email address.
type Result struct {
	Email        string       `json:"email"`
	Normalized   string       `json:"normalized"`
	Verdict      Verdict      `json:"verdict"`
	Score        int          `json:"score"` // 0–100 confidence score
	Reason       string       `json:"reason"`
	Disposable   bool         `json:"disposable"`
	RoleBased    bool         `json:"role_based"`
	FreeProvider bool         `json:"free_provider"`
	Syntax       SyntaxResult `json:"syntax"`
	DNS          DNSResult    `json:"dns"`
	SMTP         SMTPResult   `json:"smtp"`
	DurationMs   int64        `json:"duration_ms"`
}
