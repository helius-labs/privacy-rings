package shared_test

import (
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
)

// Measures the anonymous EdDSA ring transfer (2x2): Groth16 prove time and
// witness solving alone.
func benchmarkEddsaRing(b *testing.B, solveOnly bool) {
	ccs, a, owner := honestEddsaRing(b)
	witness, err := frontend.NewWitness(asCustomRingAnonymousEddsa(a, authorizeEddsa(b, a, owner, owner)), ecc.BN254.ScalarField())
	if err != nil {
		b.Fatal(err)
	}
	var pk groth16.ProvingKey
	if !solveOnly {
		if pk, _, err = groth16.Setup(ccs); err != nil {
			b.Fatal(err)
		}
	}
	run := func() error {
		if solveOnly {
			_, err := ccs.Solve(witness)
			return err
		}
		_, err := groth16.Prove(ccs, pk, witness)
		return err
	}
	if err := run(); err != nil {
		b.Fatal(err)
	}
	var samples []float64
	for b.Loop() {
		start := time.Now()
		if err := run(); err != nil {
			b.Fatal(err)
		}
		samples = append(samples, float64(time.Since(start))/float64(time.Millisecond))
	}
	slices.Sort(samples)
	b.ReportMetric(samples[len(samples)/2], "median-ms")
	b.ReportMetric(float64(ccs.GetNbConstraints()), "constraints")
}

func BenchmarkEddsaRingProve(b *testing.B) { benchmarkEddsaRing(b, false) }

func BenchmarkEddsaRingSolve(b *testing.B) { benchmarkEddsaRing(b, true) }
