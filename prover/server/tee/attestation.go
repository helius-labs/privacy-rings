package tee

import (
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/helius-labs/zolana/prover/server/logging"
)

const AttestationPath = "/attestation"

type Attestation struct {
	Platform      string `json:"platform"`
	HPKEPublicKey string `json:"hpke_public_key"`
	// Kept as explicit null on the wire for v1 contract compatibility.
	GPU      *string         `json:"gpu"`
	Evidence json.RawMessage `json:"evidence"`
}

// AttestationHandler serves GET AttestationPath?nonce=<32 byte hex>.
func (s *Server) AttestationHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		nonce, err := hex.DecodeString(r.URL.Query().Get("nonce"))
		if err != nil || len(nonce) != NonceSize {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": "invalid_nonce", "message": "nonce must be 32 bytes hex"})
			return
		}
		select {
		case s.permits <- struct{}{}:
			defer func() { <-s.permits }()
		default:
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"code": "attestation_busy", "message": "attestation capacity exhausted"})
			return
		}
		attestation, err := s.attest(r, nonce)
		if err != nil {
			logging.Logger().Error().Err(err).Msg("attestation failed")
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "attestation_unavailable", "message": "attestation is unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, attestation)
	})
}

func (s *Server) attest(r *http.Request, nonce []byte) (*Attestation, error) {
	evidence, err := s.attester.evidence(r.Context(), evidenceRequest{
		nonce:      nonce,
		reportData: ReportData(nonce, s.publicKey),
		publicKey:  s.publicKey,
	})
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(evidence)
	if err != nil {
		return nil, err
	}
	return &Attestation{
		Platform:      s.attester.platform(),
		HPKEPublicKey: hex.EncodeToString(s.publicKey),
		Evidence:      encoded,
	}, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		logging.Logger().Error().Err(err).Msg("error writing response")
	}
}
