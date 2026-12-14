package merge_test

import (
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	merge "github.com/helius-labs/zolana/prover/server/circuits/spp_merge"
	"github.com/helius-labs/zolana/prover/server/prover-test/solverbench"
)

// TestSolverProfile reports solver levels, Solve and Prove time for the
// 24-input merge. Set ZOLANA_SOLVER_PROFILE=1.
func TestSolverProfile(t *testing.T) {
	if os.Getenv("ZOLANA_SOLVER_PROFILE") != "1" {
		t.Skip("set ZOLANA_SOLVER_PROFILE=1")
	}
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder,
		merge.NewMergeCircuit(defaultFixtureInputs), frontend.WithCompressThreshold(300))
	if err != nil {
		t.Fatal(err)
	}
	solverbench.Measure(t, "merge_24", ccs, buildValidWitness(t))
}
