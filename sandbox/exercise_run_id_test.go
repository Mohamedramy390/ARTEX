package sandbox

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidExerciseRunID(t *testing.T) {
	valid := []string{
		"EX-2026-001",
		"run_1.2-beta",
		"a",
		strings.Repeat("A", 80),
	}
	for _, id := range valid {
		if !ValidExerciseRunID(id) {
			t.Errorf("expected ValidExerciseRunID(%q) = true", id)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("A", 81),
		"bad id with space",
		"bad\r\ninjected",
		"bad/slash",
		"bad:colon",
	}
	for _, id := range invalid {
		if ValidExerciseRunID(id) {
			t.Errorf("expected ValidExerciseRunID(%q) = false", id)
		}
	}
}

func TestEgressProxyInjectsExerciseRunID(t *testing.T) {
	var gotHeader string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get(ExerciseRunIDHeader)
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	policy, err := NewEgressPolicy("test", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	proxy := NewEgressProxy(policy)
	proxy.ExerciseRunID = "EX-2026-PURPLELEDGER-001"

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, target.URL+"/ping", nil)
	proxy.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotHeader != "EX-2026-PURPLELEDGER-001" {
		t.Fatalf("expected %s=%q, got %q", ExerciseRunIDHeader, "EX-2026-PURPLELEDGER-001", gotHeader)
	}
}
