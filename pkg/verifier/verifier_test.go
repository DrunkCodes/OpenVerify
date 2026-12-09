package verifier

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestValidateSyntax(t *testing.T) {
	cases := []struct {
		email      string
		valid      bool
		suggestion string
	}{
		{"Jane.Doe@Example.COM", true, ""},
		{"user+tag@sub.domain.co.uk", true, ""},
		{"founder@gmial.com", true, "founder@gmail.com"},
		{"sales@hotmial.com", true, "sales@hotmail.com"},
		{"invalid-email", false, ""},
		{"@example.com", false, ""},
		{"user@", false, ""},
		{".leading@example.com", false, ""},
		{"double..dot@example.com", false, ""},
		{"bad domain@example.com", false, ""},
		{"user@localhost", false, ""},
	}

	for _, tc := range cases {
		_, got := ValidateSyntax(tc.email)
		if got.Valid != tc.valid {
			t.Errorf("ValidateSyntax(%q).Valid = %v, want %v (reason=%q)", tc.email, got.Valid, tc.valid, got.Reason)
		}
		if got.Suggestion != tc.suggestion {
			t.Errorf("ValidateSyntax(%q).Suggestion = %q, want %q", tc.email, got.Suggestion, tc.suggestion)
		}
	}
}

func TestClassificationLists(t *testing.T) {
	if !IsDisposable("mailinator.com") || !IsDisposable("YOPMAIL.COM") {
		t.Fatal("expected mailinator.com and yopmail.com to be disposable")
	}
	if IsDisposable("stripe.com") {
		t.Fatal("stripe.com should not be disposable")
	}
	if !IsFreeProvider("gmail.com") || !IsFreeProvider("outlook.com") {
		t.Fatal("expected gmail.com and outlook.com to be free providers")
	}
	if !IsRoleBased("info") || !IsRoleBased("sales+promo") || !IsRoleBased("NoReply") {
		t.Fatal("expected info, sales+promo, and NoReply to be role-based")
	}
	if IsRoleBased("jane.doe") {
		t.Fatal("jane.doe should not be role-based")
	}
}

func startMockSMTP(t *testing.T, handler func(rcpt string) (int, string)) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				writeLine := func(s string) {
					_, _ = fmt.Fprintf(w, "%s\r\n", s)
					_ = w.Flush()
				}
				writeLine("220 mock.openverify.test ESMTP ready")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					upper := strings.ToUpper(cmd)
					switch {
					case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
						writeLine("250-mock.openverify.test")
						writeLine("250 OK")
					case strings.HasPrefix(upper, "MAIL FROM"):
						writeLine("250 OK")
					case strings.HasPrefix(upper, "RCPT TO"):
						addr := cmd[strings.Index(cmd, ":")+1:]
						addr = strings.Trim(strings.TrimSpace(addr), "<>")
						code, msg := handler(strings.ToLower(addr))
						writeLine(fmt.Sprintf("%d %s", code, msg))
					case strings.HasPrefix(upper, "QUIT"):
						writeLine("221 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, func() { _ = ln.Close() }
}

func TestSMTPDeliverableAndCatchAll(t *testing.T) {
	// 1. Strict server: accepts jane@acme.test, rejects random probe
	host, port, stop := startMockSMTP(t, func(rcpt string) (int, string) {
		if rcpt == "jane@acme.test" {
			return 250, "2.1.5 OK"
		}
		return 550, "5.1.1 User unknown"
	})
	defer stop()

	opts := DefaultOptions()
	opts.SMTPPort = port
	opts.Timeout = 3 * time.Second

	smtpRes := verifySMTP(context.Background(), "jane@acme.test", "acme.test", []string{host}, opts)
	if !smtpRes.Connected || !smtpRes.Deliverable || smtpRes.CatchAll {
		t.Fatalf("expected deliverable non-catch-all, got %+v", smtpRes)
	}

	// 2. Nonexistent mailbox
	badRes := verifySMTP(context.Background(), "nobody@acme.test", "acme.test", []string{host}, opts)
	if !badRes.Connected || badRes.Deliverable || badRes.Code != 550 {
		t.Fatalf("expected 550 undeliverable, got %+v", badRes)
	}

	// 3. Catch-all server: accepts everything
	hostCA, portCA, stopCA := startMockSMTP(t, func(string) (int, string) {
		return 250, "2.1.5 OK"
	})
	defer stopCA()

	opts.SMTPPort = portCA
	caRes := verifySMTP(context.Background(), "anyone@catchall.test", "catchall.test", []string{hostCA}, opts)
	if !caRes.Connected || !caRes.Deliverable || !caRes.CatchAll {
		t.Fatalf("expected catch-all=true, got %+v", caRes)
	}

	// 4. Greylisted server: returns 450
	hostGL, portGL, stopGL := startMockSMTP(t, func(string) (int, string) {
		return 450, "4.2.0 Greylisted, try again later"
	})
	defer stopGL()

	opts.SMTPPort = portGL
	glRes := verifySMTP(context.Background(), "user@grey.test", "grey.test", []string{hostGL}, opts)
	if !glRes.Connected || !glRes.Greylisted || glRes.Deliverable {
		t.Fatalf("expected greylisted=true, got %+v", glRes)
	}
}

func TestVerifyDisposableAndInvalidShortCircuit(t *testing.T) {
	opts := DefaultOptions()
	opts.EnableSMTP = false
	opts.EnableDNSChecks = false
	v := New(opts)

	r1 := v.Verify(context.Background(), "not-an-email")
	if r1.Verdict != VerdictUndeliverable || r1.Score != 0 {
		t.Fatalf("expected undeliverable score 0, got %+v", r1)
	}

	r2 := v.Verify(context.Background(), "temp@mailinator.com")
	if r2.Verdict != VerdictRisky || !r2.Disposable {
		t.Fatalf("expected risky disposable, got %+v", r2)
	}
}
