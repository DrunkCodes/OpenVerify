# OpenVerify

> **High-concurrency, zero-dependency, open-source email verifier written in Go — built for developers, lead-gen pipelines, and AI agents.**
>
> Verify single emails or 100,000-row CSV/JSON lists with **RFC 5322 syntax validation, typo suggestions, disposable & role-based detection, MX/SPF/DMARC lookup, mail provider fingerprinting, live SMTP `RCPT TO` handshakes, STARTTLS, catch-all probing, and SOCKS5 proxy routing** — all from **one single binary** (CLI + REST API + Docker + MCP server + Go library).

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](go.mod)
[![MCP Ready](https://img.shields.io/badge/MCP-Ready-purple.svg)](#ai-agent--mcp-server-setup)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](Dockerfile)

---

## Why OpenVerify?

Stop paying per-credit SaaS fees just to check whether an email exists. **OpenVerify** is a self-hostable, Apache-2.0 alternative built in pure Go (`0` external dependencies):

- **5-Stage Verification Pipeline**
  1. **Syntax & Typo Detection** — Strict RFC 5322 parsing + automatic typo suggestions (`gmial.com` → `gmail.com`, `hotmial.com` → `hotmail.com`, `outlok.com` → `outlook.com`, etc.)
  2. **Risk Classification** — Built-in disposable/throwaway domain detector (350+ domains), role-based detector (`info@`, `sales@`, `support@`, `noreply@`), and free provider detector
  3. **DNS & Mail Intelligence** — MX record resolution (with RFC 5321 A/AAAA fallback), SPF & DMARC checks, mail provider fingerprinting (**Google Workspace, Microsoft 365, Proofpoint, Mimecast, Yahoo, Proton, Zoho, Fastmail, Apple iCloud, AWS SES, Cloudflare**), with built-in TTL DNS caching
  4. **Live SMTP Handshake + Catch-All Probing** — Real port-25 `EHLO` → opportunistic `STARTTLS` → `MAIL FROM` → `RCPT TO` + automatic random-address catch-all probe, greylist (`450`) & mailbox-full (`552`) detection, and optional **SOCKS5 proxy** routing
  5. **Actionable Verdict & Score (`0–100`)** — Clear `deliverable`, `risky`, `undeliverable`, or `unknown` verdict with exact human/agent-readable `reason`
- **Blazing-Fast Bulk Engine** — Concurrent Go worker pool with per-domain rate limiting; reads & enriches **CSV, JSON, JSONL, and TXT** while preserving all original columns
- **All-in-One Single Binary** — `openverify check`, `openverify bulk`, `openverify domain`, `openverify serve` (REST API), and `openverify mcp` (stdio MCP server)
- **Built to Pair with [OpenScrape](https://github.com/DrunkCodes/OpenScrape)** — Scrape leads from 113+ sites with OpenScrape, then pipe the JSON/CSV straight into OpenVerify to keep only verified deliverable emails

---

## Installation

### Build from Source (Go 1.22+)
```bash
git clone https://github.com/DrunkCodes/OpenVerify.git
cd OpenVerify
go build -o openverify ./cmd/openverify
```

### Or Install Directly with `go install`
```bash
go install github.com/DrunkCodes/OpenVerify/cmd/openverify@latest
```

### Or Run with Docker (1 Command on a VPS)
```bash
docker compose up -d --build
```

---

## Quickstart

### 1. Verify a Single Email
```bash
openverify check jane@stripe.com
```

Example output:
```json
{
  "email": "jane@stripe.com",
  "normalized": "jane@stripe.com",
  "verdict": "deliverable",
  "score": 99,
  "reason": "verified deliverable via live SMTP handshake",
  "disposable": false,
  "role_based": false,
  "free_provider": false,
  "syntax": {
    "valid": true,
    "username": "jane",
    "domain": "stripe.com"
  },
  "dns": {
    "has_mx": true,
    "mx_records": ["aspmx.l.google.com"],
    "has_spf": true,
    "has_dmarc": true,
    "provider": "Google Workspace"
  },
  "smtp": {
    "attempted": true,
    "connected": true,
    "deliverable": true,
    "catch_all": false,
    "greylisted": false,
    "mailbox_full": false,
    "disabled": false,
    "host": "aspmx.l.google.com",
    "code": 250,
    "message": "250 OK",
    "used_tls": true
  },
  "duration_ms": 412
}
```

### 2. Bulk Verify CSV / JSON / JSONL (Pairs with OpenScrape)
```bash
# Enrich a CSV file (auto-detects the email column and appends openverify_* columns)
openverify bulk leads.csv --out verified_leads.csv --concurrency 50

# Clean an OpenScrape JSON export and keep ONLY deliverable leads
openverify bulk openscrape_leads.json --only-deliverable --out clean_leads.json

# DNS + syntax + disposable check only (no port 25 needed)
openverify bulk leads.csv --no-smtp --out dns_checked.csv
```

### 3. Inspect a Domain
```bash
openverify domain stripe.com
```

---

## Self-Hosted REST API

Start the built-in HTTP server:
```bash
openverify serve --addr :8080 --api-key "my-secret-key" --concurrency 50
```

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/health` | `GET` | Health check |
| `/v1/verify` | `POST` | Verify a single email (`{"email": "jane@stripe.com"}`) |
| `/v1/verify/bulk` | `POST` | Verify up to 5,000 emails concurrently (`{"emails": [...]}`) |
| `/v1/domain/{domain}` | `GET` | Inspect MX, SPF, DMARC, provider, disposable & free status |

```bash
curl -X POST http://localhost:8080/v1/verify \
  -H "Authorization: Bearer my-secret-key" \
  -H "Content-Type: application/json" \
  -d '{"email":"jane@stripe.com"}'
```

---

## AI Agent & MCP Server Setup

OpenVerify includes a built-in stdio **Model Context Protocol (MCP)** server (`openverify mcp`). Add it to **Claude Desktop, Claude Code, Cursor, Windsurf, or Antigravity**:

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

Your agent gets three tools:
1. **`verify_email`** — Full 5-stage verification for a single email
2. **`verify_emails_bulk`** — High-concurrency verification for a list of emails
3. **`check_domain`** — MX, SPF, DMARC, mail provider & disposable intelligence

---

## Using as a Go Library

```go
package main

import (
	"context"
	"fmt"

	"github.com/DrunkCodes/OpenVerify/pkg/verifier"
)

func main() {
	v := verifier.NewDefault()
	res := v.Verify(context.Background(), "jane@stripe.com")
	fmt.Printf("%s -> %s (score=%d, provider=%s)\n", res.Email, res.Verdict, res.Score, res.DNS.Provider)
}
```

---

## Note on Outbound Port 25

Live SMTP `RCPT TO` verification connects to remote mail servers on **TCP port 25**. Many residential ISPs and some cloud providers block outbound port 25 by default.

If you see `"port_25_blocked": true` in the result, you have three options:
1. **Run on a VPS with port 25 open** (e.g., Hetzner, Vultr, DigitalOcean, Contabo, OVH) using `docker compose up -d`
2. **Route through a SOCKS5 proxy** that permits port 25: `openverify check user@domain.com --proxy socks5://user:pass@host:1080`
3. **Use DNS-only mode** for fast syntax + typo + disposable + MX/SPF/DMARC filtering: `openverify check user@domain.com --no-smtp`

---

## Ecosystem

* **[OpenScrape](https://github.com/DrunkCodes/OpenScrape)** — 113+ open-source, agent-ready real-time web scrapers across Google Maps, LinkedIn, Amazon, Indeed, Zillow, Airbnb, Yelp, TikTok, X, Reddit & more.

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for details.
