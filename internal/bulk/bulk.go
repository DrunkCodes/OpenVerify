package bulk

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DrunkCodes/OpenVerify/pkg/verifier"
)

// ProcessOptions controls bulk file verification.
type ProcessOptions struct {
	InputPath       string
	OutputPath      string
	EmailColumn     string
	OnlyDeliverable bool
}

// Summary reports aggregate counts from a bulk verification run.
type Summary struct {
	Total         int `json:"total"`
	Deliverable   int `json:"deliverable"`
	Risky         int `json:"risky"`
	Undeliverable int `json:"undeliverable"`
	Unknown       int `json:"unknown"`
	Written       int `json:"written"`
}

// ProcessFile reads CSV, JSON, JSONL, or TXT, verifies all emails concurrently, and writes enriched results.
func ProcessFile(ctx context.Context, v *verifier.Verifier, opts ProcessOptions) (Summary, error) {
	ext := strings.ToLower(filepath.Ext(opts.InputPath))
	switch ext {
	case ".csv":
		return processCSV(ctx, v, opts)
	case ".json":
		return processJSON(ctx, v, opts)
	case ".jsonl", ".ndjson":
		return processJSONL(ctx, v, opts)
	default:
		return processTXT(ctx, v, opts)
	}
}

func processCSV(ctx context.Context, v *verifier.Verifier, opts ProcessOptions) (Summary, error) {
	f, err := os.Open(opts.InputPath)
	if err != nil {
		return Summary{}, err
	}
	defer f.Close()

	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		return Summary{}, fmt.Errorf("read csv: %w", err)
	}
	if len(rows) < 2 {
		return Summary{}, errors.New("csv file must contain a header row and at least one data row")
	}

	headers := rows[0]
	colIdx := findEmailColumn(headers, opts.EmailColumn)
	if colIdx < 0 {
		return Summary{}, fmt.Errorf("could not find email column (pass --column <name>); headers: %v", headers)
	}

	emails := make([]string, len(rows)-1)
	for i, row := range rows[1:] {
		if colIdx < len(row) {
			emails[i] = strings.TrimSpace(row[colIdx])
		}
	}

	results := v.VerifyBulk(ctx, emails)
	summary := summarize(results)

	out, closeFn, err := openOutput(opts.OutputPath)
	if err != nil {
		return summary, err
	}
	defer closeFn()

	writer := csv.NewWriter(out)
	outHeaders := append(append([]string{}, headers...),
		"openverify_verdict",
		"openverify_score",
		"openverify_reason",
		"openverify_disposable",
		"openverify_role",
		"openverify_catch_all",
		"openverify_provider",
	)
	if err := writer.Write(outHeaders); err != nil {
		return summary, err
	}

	for i, row := range rows[1:] {
		r := results[i]
		if opts.OnlyDeliverable && r.Verdict != verifier.VerdictDeliverable {
			continue
		}
		padded := make([]string, len(headers))
		copy(padded, row)
		enriched := append(padded,
			string(r.Verdict),
			strconv.Itoa(r.Score),
			r.Reason,
			strconv.FormatBool(r.Disposable),
			strconv.FormatBool(r.RoleBased),
			strconv.FormatBool(r.SMTP.CatchAll),
			r.DNS.Provider,
		)
		if err := writer.Write(enriched); err != nil {
			return summary, err
		}
		summary.Written++
	}
	writer.Flush()
	return summary, writer.Error()
}

func processJSON(ctx context.Context, v *verifier.Verifier, opts ProcessOptions) (Summary, error) {
	raw, err := os.ReadFile(opts.InputPath)
	if err != nil {
		return Summary{}, err
	}

	// Support either []string or []map[string]any
	var strList []string
	if err := json.Unmarshal(raw, &strList); err == nil {
		results := v.VerifyBulk(ctx, strList)
		return writeResultsJSON(results, opts)
	}

	var records []map[string]any
	if err := json.Unmarshal(raw, &records); err != nil {
		return Summary{}, fmt.Errorf("input JSON must be an array of emails or objects: %w", err)
	}

	emails := make([]string, len(records))
	for i, rec := range records {
		emails[i] = extractEmailFromMap(rec, opts.EmailColumn)
	}

	results := v.VerifyBulk(ctx, emails)
	summary := summarize(results)

	filtered := make([]map[string]any, 0, len(records))
	for i, rec := range records {
		r := results[i]
		if opts.OnlyDeliverable && r.Verdict != verifier.VerdictDeliverable {
			continue
		}
		rec["openverify"] = r
		filtered = append(filtered, rec)
		summary.Written++
	}

	out, closeFn, err := openOutput(opts.OutputPath)
	if err != nil {
		return summary, err
	}
	defer closeFn()

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return summary, enc.Encode(filtered)
}

func processJSONL(ctx context.Context, v *verifier.Verifier, opts ProcessOptions) (Summary, error) {
	f, err := os.Open(opts.InputPath)
	if err != nil {
		return Summary{}, err
	}
	defer f.Close()

	var records []map[string]any
	var emails []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			records = append(records, rec)
			emails = append(emails, extractEmailFromMap(rec, opts.EmailColumn))
		} else {
			records = append(records, map[string]any{"email": strings.Trim(line, `"`)})
			emails = append(emails, strings.Trim(line, `"`))
		}
	}
	if err := scanner.Err(); err != nil {
		return Summary{}, err
	}

	results := v.VerifyBulk(ctx, emails)
	summary := summarize(results)

	out, closeFn, err := openOutput(opts.OutputPath)
	if err != nil {
		return summary, err
	}
	defer closeFn()

	enc := json.NewEncoder(out)
	for i, rec := range records {
		r := results[i]
		if opts.OnlyDeliverable && r.Verdict != verifier.VerdictDeliverable {
			continue
		}
		rec["openverify"] = r
		if err := enc.Encode(rec); err != nil {
			return summary, err
		}
		summary.Written++
	}
	return summary, nil
}

func processTXT(ctx context.Context, v *verifier.Verifier, opts ProcessOptions) (Summary, error) {
	f, err := os.Open(opts.InputPath)
	if err != nil {
		return Summary{}, err
	}
	defer f.Close()

	var emails []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			emails = append(emails, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return Summary{}, err
	}

	results := v.VerifyBulk(ctx, emails)
	return writeResultsJSON(results, opts)
}

func writeResultsJSON(results []verifier.Result, opts ProcessOptions) (Summary, error) {
	summary := summarize(results)
	filtered := make([]verifier.Result, 0, len(results))
	for _, r := range results {
		if opts.OnlyDeliverable && r.Verdict != verifier.VerdictDeliverable {
			continue
		}
		filtered = append(filtered, r)
		summary.Written++
	}

	out, closeFn, err := openOutput(opts.OutputPath)
	if err != nil {
		return summary, err
	}
	defer closeFn()

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return summary, enc.Encode(filtered)
}

func openOutput(path string) (io.Writer, func(), error) {
	if path == "" || path == "-" {
		return os.Stdout, func() {}, nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, func() {}, err
	}
	return f, func() { _ = f.Close() }, nil
}

func findEmailColumn(headers []string, requested string) int {
	if requested != "" {
		req := strings.ToLower(strings.TrimSpace(requested))
		for i, h := range headers {
			if strings.ToLower(strings.TrimSpace(h)) == req {
				return i
			}
		}
		return -1
	}
	candidates := []string{"email", "email_address", "contact_email", "work_email", "e-mail", "mail"}
	for _, c := range candidates {
		for i, h := range headers {
			if strings.ToLower(strings.TrimSpace(h)) == c {
				return i
			}
		}
	}
	for i, h := range headers {
		if strings.Contains(strings.ToLower(h), "email") {
			return i
		}
	}
	return -1
}

func extractEmailFromMap(rec map[string]any, requested string) string {
	keys := []string{"email", "email_address", "contact_email", "work_email", "emails"}
	if requested != "" {
		keys = append([]string{requested}, keys...)
	}
	for _, k := range keys {
		for mk, mv := range rec {
			if strings.EqualFold(mk, k) {
				switch val := mv.(type) {
				case string:
					if strings.TrimSpace(val) != "" {
						return strings.TrimSpace(val)
					}
				case []any:
					if len(val) > 0 {
						if s, ok := val[0].(string); ok {
							return strings.TrimSpace(s)
						}
					}
				}
			}
		}
	}
	return ""
}

func summarize(results []verifier.Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Verdict {
		case verifier.VerdictDeliverable:
			s.Deliverable++
		case verifier.VerdictRisky:
			s.Risky++
		case verifier.VerdictUndeliverable:
			s.Undeliverable++
		default:
			s.Unknown++
		}
	}
	return s
}
