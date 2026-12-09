package server

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/helius-labs/zolana/prover/server/prover/attester"
	"github.com/helius-labs/zolana/prover/server/prover/common"
	"github.com/helius-labs/zolana/prover/server/prover/request"
)

// A key file the lockfile does not pin could pair the real verifying key with
// constraints anything solves.
func TestAttestRefusesAKeyTheLockfileDoesNotPin(t *testing.T) {
	body, err := os.ReadFile("../prover/request/testdata/transfer-2x2.json")
	if err != nil {
		t.Fatal(err)
	}
	req, err := request.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := attester.NewSigner([32]byte(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	proof := new(common.Proof)
	err = circuitProver{attester: signer}.attest(proof, req, &common.TransferProofSystem{ProvingKeySha256: [32]byte{7}})
	if err == nil || !strings.Contains(err.Error(), "lockfile") || proof.Attestation != nil {
		t.Fatalf("attested under an unpinned key: %v", err)
	}
}
