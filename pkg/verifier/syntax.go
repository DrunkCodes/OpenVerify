package verifier

import (
	"net/mail"
	"strings"
)

// commonDomainTypos maps frequent domain typos to their intended domains.
var commonDomainTypos = map[string]string{
	"gmial.com":     "gmail.com",
	"gmal.com":      "gmail.com",
	"gmai.com":      "gmail.com",
	"gamil.com":     "gmail.com",
	"gnail.com":     "gmail.com",
	"gmail.co":      "gmail.com",
	"gmail.cm":      "gmail.com",
	"gmail.con":     "gmail.com",
	"gmail.om":      "gmail.com",
	"gmaill.com":    "gmail.com",
	"hotmial.com":   "hotmail.com",
	"hotmal.com":    "hotmail.com",
	"hotmai.com":    "hotmail.com",
	"hotmail.co":    "hotmail.com",
	"hotmail.con":   "hotmail.com",
	"outlok.com":    "outlook.com",
	"outllok.com":   "outlook.com",
	"outlook.con":   "outlook.com",
	"yaho.com":      "yahoo.com",
	"yahooo.com":    "yahoo.com",
	"yhoo.com":      "yahoo.com",
	"yahoo.co":      "yahoo.com",
	"yahoo.con":     "yahoo.com",
	"icloud.co":     "icloud.com",
	"icloud.con":    "icloud.com",
	"icoud.com":     "icloud.com",
	"protonmial.com": "protonmail.com",
	"protonmal.com": "protonmail.com",
	"aol.con":       "aol.com",
	"live.con":      "live.com",
}

// ValidateSyntax checks RFC 5322 syntax, splits username/domain, and suggests typo fixes.
func ValidateSyntax(raw string) (string, SyntaxResult) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", SyntaxResult{Valid: false, Reason: "empty email address"}
	}
	if len(trimmed) > 254 {
		return strings.ToLower(trimmed), SyntaxResult{Valid: false, Reason: "exceeds max length of 254 characters"}
	}

	// Reject display names or angle brackets — require bare addr-spec.
	if strings.ContainsAny(trimmed, "<> \t\r\n") {
		return strings.ToLower(trimmed), SyntaxResult{Valid: false, Reason: "contains whitespace or angle brackets"}
	}

	parsed, err := mail.ParseAddress(trimmed)
	if err != nil || parsed.Address != trimmed {
		return strings.ToLower(trimmed), SyntaxResult{Valid: false, Reason: "invalid RFC 5322 syntax"}
	}

	at := strings.LastIndex(trimmed, "@")
	if at <= 0 || at == len(trimmed)-1 {
		return strings.ToLower(trimmed), SyntaxResult{Valid: false, Reason: "missing local part or domain"}
	}

	local := trimmed[:at]
	domain := strings.ToLower(trimmed[at+1:])

	if len(local) > 64 {
		return local + "@" + domain, SyntaxResult{Valid: false, Reason: "local part exceeds 64 characters"}
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return local + "@" + domain, SyntaxResult{Valid: false, Reason: "invalid dot placement in local part"}
	}

	if !isValidDomain(domain) {
		return strings.ToLower(local) + "@" + domain, SyntaxResult{Valid: false, Reason: "invalid domain format"}
	}

	normalized := strings.ToLower(local) + "@" + domain
	res := SyntaxResult{
		Valid:    true,
		Username: strings.ToLower(local),
		Domain:   domain,
	}

	if fixed, ok := commonDomainTypos[domain]; ok {
		res.Suggestion = strings.ToLower(local) + "@" + fixed
	}

	return normalized, res
}

func isValidDomain(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 {
		return false
	}
	if !strings.Contains(domain, ".") {
		return false
	}
	labels := strings.Split(domain, ".")
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for _, c := range tld {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
