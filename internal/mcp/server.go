package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/DrunkCodes/OpenVerify/pkg/verifier"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

var mcpTools = []map[string]any{
	{
		"name":        "verify_email",
		"description": "Verify a single email address using RFC 5322 syntax, typo detection, disposable/role classification, MX/SPF/DMARC DNS lookup, mail provider fingerprinting, and live SMTP RCPT TO + catch-all probing.",
		"inputSchema": map[string]any{
			"type":     "object",
			"required": []string{"email"},
			"properties": map[string]any{
				"email": map[string]any{
					"type":        "string",
					"description": "Email address to verify (e.g. jane@company.com)",
				},
			},
		},
	},
	{
		"name":        "verify_emails_bulk",
		"description": "Verify multiple email addresses concurrently and return structured deliverability verdicts, scores (0-100), and summary counts.",
		"inputSchema": map[string]any{
			"type":     "object",
			"required": []string{"emails"},
			"properties": map[string]any{
				"emails": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "List of email addresses to verify",
				},
			},
		},
	},
	{
		"name":        "check_domain",
		"description": "Inspect a domain's email infrastructure: MX records, SPF, DMARC, mail provider (Google Workspace, Microsoft 365, etc.), disposable status, and free-provider status.",
		"inputSchema": map[string]any{
			"type":     "object",
			"required": []string{"domain"},
			"properties": map[string]any{
				"domain": map[string]any{
					"type":        "string",
					"description": "Domain name to inspect (e.g. stripe.com)",
				},
			},
		},
	},
}

// ServeStdio runs a zero-dependency MCP JSON-RPC 2.0 server over r/w.
func ServeStdio(ctx context.Context, v *verifier.Verifier, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		if req.ID == nil {
			continue
		}

		resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
		switch req.Method {
		case "initialize":
			resp.Result = map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "openverify", "version": "1.0.0"},
			}
		case "ping":
			resp.Result = map[string]any{}
		case "tools/list":
			resp.Result = map[string]any{"tools": mcpTools}
		case "tools/call":
			var call struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &call); err != nil {
				resp.Error = &rpcError{Code: -32602, Message: "invalid tool params"}
			} else {
				result, err := dispatchTool(ctx, v, call.Name, call.Arguments)
				if err != nil {
					resp.Result = map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": err.Error()}},
					}
				} else {
					payload, _ := json.MarshalIndent(result, "", "  ")
					resp.Result = map[string]any{
						"content": []map[string]any{{"type": "text", "text": string(payload)}},
					}
				}
			}
		default:
			resp.Error = &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)}
		}

		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func dispatchTool(ctx context.Context, v *verifier.Verifier, name string, args map[string]any) (any, error) {
	switch name {
	case "verify_email":
		email, _ := args["email"].(string)
		if strings.TrimSpace(email) == "" {
			return nil, fmt.Errorf("email argument is required")
		}
		return v.Verify(ctx, email), nil

	case "verify_emails_bulk":
		rawList, ok := args["emails"].([]any)
		if !ok || len(rawList) == 0 {
			return nil, fmt.Errorf("emails array argument is required")
		}
		emails := make([]string, 0, len(rawList))
		for _, item := range rawList {
			if s, ok := item.(string); ok {
				emails = append(emails, s)
			}
		}
		results := v.VerifyBulk(ctx, emails)
		return map[string]any{
			"total":   len(results),
			"results": results,
		}, nil

	case "check_domain":
		domain, _ := args["domain"].(string)
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" {
			return nil, fmt.Errorf("domain argument is required")
		}
		return map[string]any{
			"domain":        domain,
			"disposable":    verifier.IsDisposable(domain),
			"free_provider": verifier.IsFreeProvider(domain),
			"dns":           v.CheckDomain(ctx, domain),
		}, nil

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}
