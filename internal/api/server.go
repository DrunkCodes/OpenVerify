package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/DrunkCodes/OpenVerify/pkg/verifier"
)

// Server exposes OpenVerify over HTTP JSON endpoints.
type Server struct {
	verifier *verifier.Verifier
	apiKey   string
}

// NewServer creates an HTTP handler for OpenVerify. If apiKey is non-empty,
// clients must pass Authorization: Bearer <apiKey> or X-API-Key: <apiKey>.
func NewServer(v *verifier.Verifier, apiKey string) http.Handler {
	s := &Server{verifier: v, apiKey: strings.TrimSpace(apiKey)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("POST /v1/verify", s.withAuth(s.handleVerify))
	mux.HandleFunc("POST /v1/verify/bulk", s.withAuth(s.handleVerifyBulk))
	mux.HandleFunc("GET /v1/domain/{domain}", s.withAuth(s.handleDomain))
	return withCORS(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "openverify",
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(body.Email) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email is required"})
		return
	}
	res := s.verifier.Verify(r.Context(), body.Email)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVerifyBulk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Emails []string `json:"emails"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 10<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if len(body.Emails) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "emails array is required"})
		return
	}
	if len(body.Emails) > 5000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum 5000 emails per bulk request"})
		return
	}

	results := s.verifier.VerifyBulk(r.Context(), body.Emails)
	counts := map[string]int{
		"total":         len(results),
		"deliverable":   0,
		"risky":         0,
		"undeliverable": 0,
		"unknown":       0,
	}
	for _, res := range results {
		counts[string(res.Verdict)]++
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary": counts,
		"results": results,
	})
}

func (s *Server) handleDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.PathValue("domain")))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
		return
	}
	dnsRes := s.verifier.CheckDomain(r.Context(), domain)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":        domain,
		"disposable":    verifier.IsDisposable(domain),
		"free_provider": verifier.IsFreeProvider(domain),
		"dns":           dnsRes,
	})
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey != "" {
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			headerKey := r.Header.Get("X-API-Key")
			if bearer != s.apiKey && headerKey != s.apiKey {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
