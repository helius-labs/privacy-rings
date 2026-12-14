package shared_test

import (
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana/prover/server/prover-test/spp/protocol"
)

// benchmarkProve reports the median Groth16 proving time of one honest
// witness together with the constraint count of its circuit.
func benchmarkProve(b *testing.B, ccs constraint.ConstraintSystem, assignment frontend.Circuit) {
	b.Helper()
	pk, _, err := groth16.Setup(ccs)
	if err != nil {
		b.Fatal(err)
	}
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		b.Fatal(err)
	}
	if _, err := groth16.Prove(ccs, pk, witness); err != nil {
		b.Fatal(err)
	}
	var samples []float64
	for b.Loop() {
		start := time.Now()
		if _, err := groth16.Prove(ccs, pk, witness); err != nil {
			b.Fatal(err)
		}
		samples = append(samples, float64(time.Since(start))/float64(time.Millisecond))
	}
	slices.Sort(samples)
	b.ReportMetric(samples[len(samples)/2], "median-ms")
	b.ReportMetric(float64(ccs.GetNbConstraints()), "constraints")
}

func BenchmarkCustomRingAnonymousEddsaProve(b *testing.B) {
	ccs, a, owner := honestEddsaRing(b)
	benchmarkProve(b, ccs, asCustomRingAnonymousEddsa(a, authorizeEddsa(b, a, owner, owner)))
}

func BenchmarkDefaultRingConfidentialInCircuitEddsaProve(b *testing.B) {
	shape := protocol.Shape{NInputs: 2, NOutputs: 8}
	owner := hiddenOwnerKey(0x91)
	a := relayedConfidentialEddsaAssignment(b, shape, owner)
	benchmarkProve(b, compileConfidentialEddsa(b, shape), asDefaultRingConfidentialInCircuitEddsa(a, authorizeConfidentialEddsa(b, a, owner, owner)))
}
