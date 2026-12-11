package nullifiertreetest

import (
	"math/big"
	"os"
	"testing"

	"github.com/helius-labs/zolana/prover/server/prover-test/solverbench"
	nullifiertree "github.com/helius-labs/zolana/prover/server/prover/nullifier_tree"
)

// TestSolverProfile reports solver levels, Solve and Prove time for the
// height-40, batch-10 address append. Set ZOLANA_SOLVER_PROFILE=1.
func TestSolverProfile(t *testing.T) {
	if os.Getenv("ZOLANA_SOLVER_PROFILE") != "1" {
		t.Skip("set ZOLANA_SOLVER_PROFILE=1")
	}
	const height, batch = 40, 10
	values := make([]*big.Int, batch)
	for i := range values {
		values[i] = new(big.Int).Lsh(big.NewInt(int64(i)+1), 200)
	}
	params, err := BuildAddressAppendParamsFromValues(height, values, 1)
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := params.CreateWitness()
	if err != nil {
		t.Fatal(err)
	}
	ccs, err := nullifiertree.R1CSBatchAddressAppend(height, batch)
	if err != nil {
		t.Fatal(err)
	}
	solverbench.Measure(t, "batch_address-append_40_10", ccs, assignment)
}
