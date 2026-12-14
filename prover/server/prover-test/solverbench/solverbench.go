// Package solverbench measures how much of a Groth16 proof is witness solving.
// It reports the gnark solver's level count, the median r1cs.Solve time and the
// median groth16.Prove time (Prove solves again, then runs the MSMs and FFTs)
// against a DummySetup proving key, which has the real key's shape.
package solverbench

import (
	"sort"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	cs_bn254 "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
)

// runs is how many times Measure solves and proves; it logs the medians.
const runs = 11

// Measure solves and proves assignment against ccs and logs the solver level
// count and the median Solve and Prove times.
func Measure(tb testing.TB, name string, ccs constraint.ConstraintSystem, assignment frontend.Circuit) {
	tb.Helper()
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		tb.Fatal(err)
	}
	r1cs, ok := ccs.(*cs_bn254.R1CS)
	if !ok {
		tb.Fatalf("%s: not a BN254 R1CS", name)
	}
	pk, err := groth16.DummySetup(ccs)
	if err != nil {
		tb.Fatal(err)
	}
	solve := make([]time.Duration, 0, runs)
	prove := make([]time.Duration, 0, runs)
	for i := 0; i < runs; i++ {
		start := time.Now()
		if _, err := ccs.Solve(witness); err != nil {
			tb.Fatalf("%s: solve: %v", name, err)
		}
		solve = append(solve, time.Since(start))
		start = time.Now()
		if _, err := groth16.Prove(ccs, pk, witness); err != nil {
			tb.Fatalf("%s: prove: %v", name, err)
		}
		prove = append(prove, time.Since(start))
	}
	solveMedian, proveMedian := median(solve), median(prove)
	tb.Logf("%s: constraints=%d levels=%d solve=%v prove=%v solve/prove=%.1f%%",
		name, ccs.GetNbConstraints(), len(r1cs.Levels), solveMedian, proveMedian,
		100*float64(solveMedian)/float64(proveMedian))
}

func median(xs []time.Duration) time.Duration {
	sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
	return xs[len(xs)/2]
}
