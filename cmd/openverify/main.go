package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DrunkCodes/OpenVerify/internal/api"
	"github.com/DrunkCodes/OpenVerify/internal/bulk"
	"github.com/DrunkCodes/OpenVerify/internal/mcp"
	"github.com/DrunkCodes/OpenVerify/pkg/verifier"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "check":
		runCheck(args)
	case "bulk":
		runBulk(args)
	case "domain":
		runDomain(args)
	case "serve":
		runServe(args)
	case "mcp":
		runMCP(args)
	case "version", "--version", "-v":
		fmt.Printf("openverify v%s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`OpenVerify — High-Concurrency, Open-Source Email Verifier (CLI + REST API + MCP)

Usage:
  openverify check <email> [flags]       Verify a single email address
  openverify bulk <file> [flags]         Verify CSV, JSON, JSONL, or TXT files concurrently
  openverify domain <domain> [flags]     Check MX, SPF, DMARC, mail provider & disposable status
  openverify serve [flags]               Start the HTTP REST API server
  openverify mcp [flags]                 Start the stdio MCP server for AI agents
  openverify version                     Print version

Common Flags:
  --no-smtp                Skip live SMTP port-25 handshake (syntax + DNS/MX/SPF/DMARC only)
  --no-catch-all           Skip catch-all mailbox probing
  --proxy <socks5://...>   Route SMTP port-25 traffic through a SOCKS5 proxy [env: OPENVERIFY_PROXY]
  --from <email>           MAIL FROM address for SMTP handshake (default: verify@openverify.local)
  --hello <domain>         EHLO domain (default: openverify.local)
  --timeout <duration>     Per-connection timeout (default: 10s)

Examples:
  openverify check jane@stripe.com
  openverify check user@gmial.com --no-smtp
  openverify bulk leads.csv --column email --out verified.csv --concurrency 50
  openverify bulk openscrape_leads.json --only-deliverable --out clean_leads.json
  openverify serve --addr :8080 --api-key secret
  openverify mcp
`)
}

func addCommonFlags(fs *flag.FlagSet, opts *verifier.Options) {
	noSMTP := fs.Bool("no-smtp", false, "Disable live SMTP verification")
	noCatchAll := fs.Bool("no-catch-all", false, "Disable catch-all detection")
	proxy := fs.String("proxy", os.Getenv("OPENVERIFY_PROXY"), "Optional SOCKS5 proxy URL (socks5://user:pass@host:1080)")
	from := fs.String("from", opts.FromEmail, "MAIL FROM envelope address")
	hello := fs.String("hello", opts.HelloDomain, "EHLO/HELO domain")
	timeout := fs.Duration("timeout", opts.Timeout, "Network timeout per DNS/SMTP operation")
	concurrency := fs.Int("concurrency", opts.Concurrency, "Max concurrent verifications")
	perDomain := fs.Int("per-domain", opts.PerDomainConcurrency, "Max concurrent SMTP connections per domain")

	// Stash closure via VisitAll after Parse
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: openverify %s [flags]\n", fs.Name())
		fs.PrintDefaults()
	}

	// Store pointers in package-level helper via applyCommonFlags
	commonFlagBindings[fs] = func() {
		opts.EnableSMTP = !*noSMTP
		opts.EnableCatchAll = !*noCatchAll
		opts.ProxyURL = *proxy
		opts.FromEmail = *from
		opts.HelloDomain = *hello
		opts.Timeout = *timeout
		opts.Concurrency = *concurrency
		opts.PerDomainConcurrency = *perDomain
	}
}

var commonFlagBindings = map[*flag.FlagSet]func(){}

func runCheck(args []string) {
	opts := verifier.DefaultOptions()
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	addCommonFlags(fs, &opts)
	pretty := fs.Bool("pretty", true, "Pretty-print JSON output")

	// Allow email before or after flags
	email, flagArgs := extractPositional(args)
	_ = fs.Parse(flagArgs)
	commonFlagBindings[fs]()
	if email == "" && fs.NArg() > 0 {
		email = fs.Arg(0)
	}
	if email == "" {
		fmt.Fprintln(os.Stderr, "Error: specify an email address, e.g. \"openverify check jane@stripe.com\"")
		os.Exit(1)
	}

	v := verifier.New(opts)
	res := v.Verify(context.Background(), email)

	enc := json.NewEncoder(os.Stdout)
	if *pretty {
		enc.SetIndent("", "  ")
	}
	_ = enc.Encode(res)
}

func runDomain(args []string) {
	opts := verifier.DefaultOptions()
	fs := flag.NewFlagSet("domain", flag.ExitOnError)
	timeout := fs.Duration("timeout", opts.Timeout, "DNS lookup timeout")
	domain, flagArgs := extractPositional(args)
	_ = fs.Parse(flagArgs)
	if domain == "" && fs.NArg() > 0 {
		domain = fs.Arg(0)
	}
	if domain == "" {
		fmt.Fprintln(os.Stderr, "Error: specify a domain, e.g. \"openverify domain stripe.com\"")
		os.Exit(1)
	}

	opts.Timeout = *timeout
	v := verifier.New(opts)
	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()

	dnsRes := v.CheckDomain(ctx, domain)
	out := map[string]any{
		"domain":        domain,
		"disposable":    verifier.IsDisposable(domain),
		"free_provider": verifier.IsFreeProvider(domain),
		"dns":           dnsRes,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func runBulk(args []string) {
	opts := verifier.DefaultOptions()
	fs := flag.NewFlagSet("bulk", flag.ExitOnError)
	addCommonFlags(fs, &opts)
	outPath := fs.String("out", "", "Output file path (.csv, .json, .jsonl). Defaults to stdout.")
	column := fs.String("column", "", "Email column/field name (auto-detected if omitted)")
	onlyDeliverable := fs.Bool("only-deliverable", false, "Only write rows with verdict=deliverable")

	inputPath, flagArgs := extractPositional(args)
	_ = fs.Parse(flagArgs)
	commonFlagBindings[fs]()
	if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}
	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "Error: specify an input file, e.g. \"openverify bulk leads.csv --out verified.csv\"")
		os.Exit(1)
	}

	v := verifier.New(opts)
	summary, err := bulk.ProcessFile(context.Background(), v, bulk.ProcessOptions{
		InputPath:       inputPath,
		OutputPath:      *outPath,
		EmailColumn:     *column,
		OnlyDeliverable: *onlyDeliverable,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "[openverify] Verified %d emails -> deliverable=%d risky=%d undeliverable=%d unknown=%d (written=%d)\n",
		summary.Total, summary.Deliverable, summary.Risky, summary.Undeliverable, summary.Unknown, summary.Written)
}

func runServe(args []string) {
	opts := verifier.DefaultOptions()
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addCommonFlags(fs, &opts)
	addr := fs.String("addr", ":8080", "Listen address (e.g. :8080 or 127.0.0.1:8080)")
	apiKey := fs.String("api-key", os.Getenv("OPENVERIFY_API_KEY"), "Optional Bearer/X-API-Key token")
	_ = fs.Parse(args)
	commonFlagBindings[fs]()

	v := verifier.New(opts)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           api.NewServer(v, *apiKey),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(os.Stderr, "[openverify] HTTP API listening on %s (SMTP=%v, CatchAll=%v)\n", *addr, opts.EnableSMTP, opts.EnableCatchAll)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "Server error: %v\n", err)
		os.Exit(1)
	}
}

func runMCP(args []string) {
	opts := verifier.DefaultOptions()
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	addCommonFlags(fs, &opts)
	_ = fs.Parse(args)
	commonFlagBindings[fs]()

	v := verifier.New(opts)
	if err := mcp.ServeStdio(context.Background(), v, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "MCP server error: %v\n", err)
		os.Exit(1)
	}
}

// extractPositional pulls the first non-flag argument so users can write either
// `openverify check a@b.com --no-smtp` or `openverify check --no-smtp a@b.com`.
func extractPositional(args []string) (string, []string) {
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		return args[0], args[1:]
	}
	return "", args
}
