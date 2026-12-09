package verifier

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// verifySMTP attempts an SMTP RCPT TO handshake against the top MX hosts (up to 2).
func verifySMTP(ctx context.Context, email, domain string, mxHosts []string, opts Options) SMTPResult {
	res := SMTPResult{Attempted: true}
	if len(mxHosts) == 0 {
		res.Message = "no MX hosts available"
		return res
	}

	port := opts.SMTPPort
	if port <= 0 {
		port = 25
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	maxHosts := len(mxHosts)
	if maxHosts > 2 {
		maxHosts = 2
	}

	var lastErr error
	for _, host := range mxHosts[:maxHosts] {
		attempt := probeSMTPServer(ctx, host, port, email, domain, opts, timeout)
		if attempt.Connected {
			return attempt
		}
		res.Host = host
		res.Message = attempt.Message
		res.Port25Blocked = attempt.Port25Blocked
		lastErr = errors.New(attempt.Message)
	}

	if lastErr != nil && res.Message == "" {
		res.Message = lastErr.Error()
	}
	return res
}

func probeSMTPServer(
	ctx context.Context,
	host string,
	port int,
	email string,
	domain string,
	opts Options,
	timeout time.Duration,
) SMTPResult {
	res := SMTPResult{
		Attempted: true,
		Host:      host,
	}

	connCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialContext(connCtx, addr, opts.ProxyURL, timeout)
	if err != nil {
		res.Message = err.Error()
		res.Port25Blocked = isLikelyPort25Blocked(err, port)
		return res
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		res.Message = fmt.Sprintf("smtp banner error: %v", err)
		return res
	}
	defer func() {
		_ = client.Quit()
	}()

	res.Connected = true

	hello := opts.HelloDomain
	if hello == "" {
		hello = "openverify.local"
	}
	if err := client.Hello(hello); err != nil {
		res.Code, res.Message = extractSMTPError(err)
		return res
	}

	// Opportunistic STARTTLS
	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsCfg := &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, // Many MX servers present self-signed or mismatched certs on port 25
		}
		if err := client.StartTLS(tlsCfg); err == nil {
			res.UsedTLS = true
		}
	}

	from := opts.FromEmail
	if from == "" {
		from = "verify@openverify.local"
	}
	if err := client.Mail(from); err != nil {
		res.Code, res.Message = extractSMTPError(err)
		classifySMTPCode(&res, res.Code, res.Message)
		return res
	}

	// Primary RCPT TO check
	rcptErr := client.Rcpt(email)
	if rcptErr == nil {
		res.Deliverable = true
		res.Code = 250
		res.Message = "250 OK"
	} else {
		res.Code, res.Message = extractSMTPError(rcptErr)
		classifySMTPCode(&res, res.Code, res.Message)
	}

	// Catch-all probe: only needed when primary RCPT TO succeeded.
	if res.Deliverable && opts.EnableCatchAll {
		randomLocal := "openverify-probe-" + randomHex(8)
		fakeEmail := randomLocal + "@" + domain
		if err := client.Rcpt(fakeEmail); err == nil {
			res.CatchAll = true
		}
	}

	return res
}

func extractSMTPError(err error) (int, string) {
	if err == nil {
		return 250, "OK"
	}
	var tpErr *textproto.Error
	if errors.As(err, &tpErr) {
		return tpErr.Code, strings.TrimSpace(tpErr.Msg)
	}
	return 0, err.Error()
}

func classifySMTPCode(res *SMTPResult, code int, msg string) {
	lower := strings.ToLower(msg)
	switch {
	case code >= 250 && code <= 252:
		res.Deliverable = true
	case code == 552 || (code == 452 && strings.Contains(lower, "full")) || strings.Contains(lower, "over quota") || strings.Contains(lower, "mailbox full"):
		res.MailboxFull = true
	case code == 421 || code == 450 || code == 451 || code == 452 || strings.Contains(lower, "greylist") || strings.Contains(lower, "try again"):
		res.Greylisted = true
	case code == 550 || code == 551 || code == 553 || code == 554:
		if strings.Contains(lower, "disabled") || strings.Contains(lower, "suspended") || strings.Contains(lower, "inactive") {
			res.Disabled = true
		}
		res.Deliverable = false
	}
}

func isLikelyPort25Blocked(err error, port int) bool {
	if port != 25 || err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "connection timed out") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "network is unreachable")
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
