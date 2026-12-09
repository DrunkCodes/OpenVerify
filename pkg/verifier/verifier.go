package verifier

import (
	"context"
	"net"
	"sync"
	"time"
)

// Verifier performs multi-stage email verification (syntax, classification, DNS, SMTP, catch-all).
type Verifier struct {
	opts      Options
	resolver  *net.Resolver
	dnsCache  *dnsCache
	domainMu  sync.Mutex
	domainSem map[string]chan struct{}
}

// New creates a new Verifier with the given options (zero fields fall back to DefaultOptions).
func New(opts Options) *Verifier {
	def := DefaultOptions()
	if opts.FromEmail == "" {
		opts.FromEmail = def.FromEmail
	}
	if opts.HelloDomain == "" {
		opts.HelloDomain = def.HelloDomain
	}
	if opts.Timeout <= 0 {
		opts.Timeout = def.Timeout
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = def.Concurrency
	}
	if opts.PerDomainConcurrency <= 0 {
		opts.PerDomainConcurrency = def.PerDomainConcurrency
	}
	if opts.SMTPPort <= 0 {
		opts.SMTPPort = def.SMTPPort
	}
	return &Verifier{
		opts:      opts,
		resolver:  net.DefaultResolver,
		dnsCache:  newDNSCache(10 * time.Minute),
		domainSem: make(map[string]chan struct{}),
	}
}

// NewDefault creates a Verifier with DefaultOptions().
func NewDefault() *Verifier {
	return New(DefaultOptions())
}

// CheckDomain runs DNS/MX/SPF/DMARC/provider checks for a domain without verifying a specific mailbox.
func (v *Verifier) CheckDomain(ctx context.Context, domain string) DNSResult {
	if cached, ok := v.dnsCache.get(domain); ok {
		return cached
	}
	res := LookupDNS(ctx, domain, v.resolver)
	v.dnsCache.set(domain, res)
	return res
}

// Verify runs the full verification pipeline on a single email address.
func (v *Verifier) Verify(ctx context.Context, email string) Result {
	start := time.Now()
	normalized, syn := ValidateSyntax(email)

	res := Result{
		Email:      email,
		Normalized: normalized,
		Syntax:     syn,
	}

	if !syn.Valid {
		res.Verdict = VerdictUndeliverable
		res.Score = 0
		res.Reason = "invalid syntax: " + syn.Reason
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	res.Disposable = IsDisposable(syn.Domain)
	res.FreeProvider = IsFreeProvider(syn.Domain)
	res.RoleBased = IsRoleBased(syn.Username)

	if res.Disposable {
		res.Verdict = VerdictRisky
		res.Score = 15
		res.Reason = "disposable / temporary email domain"
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	// Stage 3: DNS / MX / SPF / DMARC
	if v.opts.EnableDNSChecks {
		res.DNS = v.CheckDomain(ctx, syn.Domain)
		if !res.DNS.HasMX {
			res.Verdict = VerdictUndeliverable
			res.Score = 5
			res.Reason = "domain has no MX or A/AAAA mail records"
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
	}

	// Stage 4: Live SMTP RCPT TO + Catch-All
	if v.opts.EnableSMTP && len(res.DNS.MXRecords) > 0 {
		sem := v.getDomainSemaphore(syn.Domain)
		select {
		case sem <- struct{}{}:
			res.SMTP = verifySMTP(ctx, normalized, syn.Domain, res.DNS.MXRecords, v.opts)
			<-sem
		case <-ctx.Done():
			res.SMTP = SMTPResult{Attempted: true, Message: ctx.Err().Error()}
		}
	}

	scoreAndClassify(&res, v.opts)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// VerifyBulk verifies a slice of emails concurrently while preserving input order.
func (v *Verifier) VerifyBulk(ctx context.Context, emails []string) []Result {
	results := make([]Result, len(emails))
	if len(emails) == 0 {
		return results
	}

	workers := v.opts.Concurrency
	if workers > len(emails) {
		workers = len(emails)
	}

	type job struct {
		idx   int
		email string
	}
	jobs := make(chan job, len(emails))
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					results[j.idx] = Result{
						Email:   j.email,
						Verdict: VerdictUnknown,
						Reason:  "cancelled",
					}
					continue
				}
				results[j.idx] = v.Verify(ctx, j.email)
			}
		}()
	}

	for i, email := range emails {
		jobs <- job{idx: i, email: email}
	}
	close(jobs)
	wg.Wait()
	return results
}

func (v *Verifier) getDomainSemaphore(domain string) chan struct{} {
	v.domainMu.Lock()
	defer v.domainMu.Unlock()
	sem, ok := v.domainSem[domain]
	if !ok {
		sem = make(chan struct{}, v.opts.PerDomainConcurrency)
		v.domainSem[domain] = sem
	}
	return sem
}

func scoreAndClassify(res *Result, opts Options) {
	// If SMTP was disabled (DNS-only mode)
	if !opts.EnableSMTP {
		score := 70
		if res.DNS.HasSPF {
			score += 5
		}
		if res.DNS.HasDMARC {
			score += 5
		}
		if res.RoleBased {
			score -= 15
			res.Verdict = VerdictRisky
			res.Reason = "valid syntax & MX records (SMTP skipped), role-based address"
		} else {
			res.Verdict = VerdictUnknown
			res.Reason = "valid syntax & MX records (SMTP check disabled)"
		}
		res.Score = clampScore(score)
		return
	}

	// SMTP attempted
	if !res.SMTP.Connected {
		res.Verdict = VerdictUnknown
		res.Score = 45
		if res.SMTP.Port25Blocked {
			res.Reason = "valid MX records, but outbound port 25 appears blocked (run on a VPS or pass --proxy socks5://...)"
		} else {
			res.Reason = "valid MX records, but SMTP server could not be reached"
		}
		return
	}

	if res.SMTP.MailboxFull {
		res.Verdict = VerdictRisky
		res.Score = 30
		res.Reason = "mailbox exists but is full / over quota"
		return
	}

	if res.SMTP.Greylisted {
		res.Verdict = VerdictUnknown
		res.Score = 50
		res.Reason = "mail server temporarily deferred verification (greylisted / rate-limited)"
		return
	}

	if !res.SMTP.Deliverable {
		res.Verdict = VerdictUndeliverable
		res.Score = 5
		if res.SMTP.Disabled {
			res.Reason = "mailbox is disabled or suspended"
		} else {
			res.Reason = "mailbox rejected by SMTP server (user does not exist)"
		}
		return
	}

	// SMTP accepted RCPT TO
	if res.SMTP.CatchAll {
		res.Verdict = VerdictRisky
		score := 60
		if res.RoleBased {
			score -= 10
		}
		res.Score = clampScore(score)
		res.Reason = "domain is catch-all (accepts mail for any address)"
		return
	}

	if res.RoleBased {
		res.Verdict = VerdictRisky
		res.Score = 75
		res.Reason = "deliverable via SMTP, but role-based mailbox"
		return
	}

	score := 95
	if res.DNS.HasSPF && res.DNS.HasDMARC {
		score = 99
	}
	res.Verdict = VerdictDeliverable
	res.Score = score
	res.Reason = "verified deliverable via live SMTP handshake"
}

func clampScore(s int) int {
	if s < 0 {
		return 0
	}
	if s > 100 {
		return 100
	}
	return s
}
