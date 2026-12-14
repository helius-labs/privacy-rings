package transaction

import (
	"fmt"
	"os"
	"testing"

	"github.com/helius-labs/zolana/prover/server/prover-test/solverbench"
	"github.com/helius-labs/zolana/prover/server/prover-test/spp/protocol"
)

// TestSolverProfile reports solver levels, Solve and Prove time for the
// custom-ring confidential EdDSA transact. Set ZOLANA_SOLVER_PROFILE=1.
func TestSolverProfile(t *testing.T) {
	if os.Getenv("ZOLANA_SOLVER_PROFILE") != "1" {
		t.Skip("set ZOLANA_SOLVER_PROFILE=1")
	}
	for _, shape := range []protocol.Shape{{NInputs: 2, NOutputs: 4}, {NInputs: 8, NOutputs: 2}} {
		tx, _, err := benchmarkTransaction(shape)
		if err != nil {
			t.Fatal(err)
		}
		ccs, err := Compile(shape)
		if err != nil {
			t.Fatal(err)
		}
		built, err := buildProofAssignment(shape, tx, proofBuildOptions{})
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("transfer_custom_ring_%d_%d", shape.NInputs, shape.NOutputs)
		solverbench.Measure(t, name, ccs, built.witness)
	}
}
