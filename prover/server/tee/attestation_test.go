package tee

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// testdata is shared with the Rust and TypeScript clients.
const testdata = "../../tee/testdata"

// serveAttestation fails unless the answer carries exactly the contract fields.
func serveAttestation(t *testing.T, s *Server, nonce string, evidenceFields ...string) Attestation {
	t.Helper()
	recorder := httptest.NewRecorder()
	s.AttestationHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, AttestationPath+"?nonce="+nonce, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d body %s", recorder.Code, recorder.Body)
	}
	requireFields(t, recorder.Body.Bytes(), "platform", "hpke_public_key", "gpu", "evidence")
	var attestation Attestation
	if err := json.Unmarshal(recorder.Body.Bytes(), &attestation); err != nil {
		t.Fatal(err)
	}
	requireFields(t, attestation.Evidence, evidenceFields...)
	return attestation
}

func requireFields(t *testing.T, raw []byte, want ...string) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Fatalf("fields %v, want %v", got, want)
	}
}

func TestAttestationHandlerRejectsBadNonce(t *testing.T) {
	s := testServer(t)
	for _, query := range []string{"", "?nonce=zz", "?nonce=" + strings.Repeat("00", 31)} {
		recorder := httptest.NewRecorder()
		s.AttestationHandler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, AttestationPath+query, nil))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%q: status %d", query, recorder.Code)
		}
	}
}
