# AGENTS.md — OpenVerify Guide for AI Agents

**OpenVerify** is a single-binary, zero-dependency Go email verifier with a CLI, HTTP REST API, Go library, and stdio **MCP server**.

## CLI Quick Commands

```bash
# Verify a single email (returns structured JSON)
openverify check jane@stripe.com

# Verify without port-25 SMTP (syntax + typo + disposable + MX/SPF/DMARC + provider)
openverify check jane@stripe.com --no-smtp

# Bulk verify CSV, JSON, JSONL, or TXT (auto-detects email column, preserves all fields)
openverify bulk leads.csv --out verified.csv --concurrency 50
openverify bulk leads.json --only-deliverable --out clean_leads.json

# Inspect a domain's mail infrastructure
openverify domain stripe.com

# Route SMTP port-25 traffic through a SOCKS5 proxy
openverify check jane@stripe.com --proxy socks5://user:pass@proxy-host:1080
```

## MCP Server

Start the built-in stdio MCP server:
```bash
openverify mcp
```

Exposed MCP tools:
1. `verify_email({ email })`
2. `verify_emails_bulk({ emails })`
3. `check_domain({ domain })`

## Interpreting Verdicts

- `deliverable` (score 95–99) — Valid syntax, MX present, live SMTP accepted RCPT TO, not catch-all, not role-based.
- `risky` (score 15–75) — Disposable domain, catch-all server, role-based mailbox (`info@`, `sales@`), or mailbox full.
- `undeliverable` (score 0–5) — Invalid syntax, no MX/A records, or SMTP server rejected mailbox (`550`).
- `unknown` (score 45–50) — Greylisted (`450`), SMTP skipped (`--no-smtp`), or outbound port 25 is blocked by the host ISP (check `smtp.port_25_blocked: true` and recommend running on a VPS or passing `--proxy socks5://...`).
