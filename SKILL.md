---
name: openverify
description: Verify single or bulk email addresses (CSV, JSON, JSONL, TXT) using RFC 5322 syntax checks, typo suggestions, disposable/role detection, MX/SPF/DMARC DNS lookup, mail provider fingerprinting, and live SMTP RCPT TO + catch-all probing via CLI, REST API, or MCP.
---

# OpenVerify Skill

Use OpenVerify whenever you need to validate emails, clean scraped lead lists (e.g., from OpenScrape), or inspect a domain's email infrastructure.

## CLI Workflow

```bash
# Single email
openverify check user@company.com

# Bulk clean a CSV or JSON lead list
openverify bulk leads.csv --out verified.csv --only-deliverable

# Domain DNS / MX / SPF / DMARC / Provider check
openverify domain company.com
```

If outbound port 25 is blocked in the current environment (`smtp.port_25_blocked: true`), pass `--proxy socks5://user:pass@host:1080` (or `OPENVERIFY_PROXY`) or `--no-smtp` for DNS-only verification.

## MCP Server Config

```json
{
  "mcpServers": {
    "openverify": {
      "command": "/absolute/path/to/openverify",
      "args": ["mcp"],
      "env": {
        "OPENVERIFY_PROXY": "socks5://user:pass@proxy-host:1080"
      }
    }
  }
}
```
