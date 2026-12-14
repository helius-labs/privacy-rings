// Package fingerprint guards against silent circuit drift: if a circuit's
// constraint system changes without the proving/verifying keys being rotated,
// every proof breaks (wrong witness size against stale keys, or a stale
// on-chain verifying key rejecting a fresh proof). #113 shipped exactly that.
//
// Each representative circuit is compiled and fingerprinted by its constraint
// and public-variable counts. A change here means the circuit changed; the fix
// is NOT to blindly update these numbers but to run the full rotation:
//
//	prover/server/scripts/rotate_proving_keys.sh
//
// which regenerates proving keys, regenerates and commits the Rust verifying
// keys (interface + tree crates), regenerates proving-keys.lock,
// and uploads the keys to a new immutable version folder in S3. Only then update
// the pinned values below (UPDATE_FINGERPRINTS=1 prints the current ones).
package fingerprint

import (
	"fmt"
	"os"
	"testing"

	"github.com/consensys/gnark/constraint"

	mergeprover "github.com/helius-labs/zolana/prover/server/prover/merge"
	nulltree "github.com/helius-labs/zolana/prover/server/prover/nullifier_tree"
	eddsaprover "github.com/helius-labs/zolana/prover/server/prover/transfer_eddsa"
)

type fingerprint struct {
	constraints int
	public      int
	// matrix is matrixHash: the R1CS rows, wire ids and wire counts the proving
	// and verifying keys are set up from. A solver-only change (hints, solver
	// instructions) keeps it, and the committed keys keep proving.
	matrix string
}

// Representative circuit per distinct constraint profile. The other transfer
// shapes share the same gadget bodies as the entries below, so a gadget-level
// change (the #113 class of break) trips at least these fingerprints. Keep this
// set small: gnark compilation is expensive.
func compileFingerprints(t *testing.T) map[string]fingerprint {
	t.Helper()
	out := make(map[string]fingerprint)

	add := func(name string, cs constraint.ConstraintSystem, err error) {
		if err != nil {
			t.Fatalf("compile %s: %v", name, err)
		}
		out[name] = fingerprint{
			constraints: cs.GetNbConstraints(),
			public:      cs.GetNbPublicVariables(),
			matrix:      matrixHash(cs),
		}
	}

	eddsa, err := eddsaprover.R1CSTransfer(2, 4, eddsaprover.ConfidentialVariant)
	add("transfer_confidential_2_4", eddsa, err)

	ring, err := eddsaprover.R1CSTransfer(2, 4, eddsaprover.RingVariant)
	add("transfer_ring_2_4", ring, err)

	ringAuthority, err := eddsaprover.R1CSTransfer(2, 2, eddsaprover.RingAuthorityVariant)
	add("transfer_ring_authority_2_2", ringAuthority, err)

	anonymousRing, err := eddsaprover.R1CSAnonymousEddsaTransfer(2, 4)
	add("transfer_eddsa_ring_2_4", anonymousRing, err)

	confidentialEddsa, err := eddsaprover.R1CSConfidentialEddsaTransfer(2, 8)
	add("transfer_confidential_eddsa_2_8", confidentialEddsa, err)

	merged, err := mergeprover.R1CSMerge(24)
	add("merge_24_1", merged, err)

	mergedRing, err := mergeprover.R1CSMergeRing(24)
	add("merge_ring_24_1", mergedRing, err)

	batch, err := nulltree.R1CSBatchAddressAppend(40, 10)
	add("batch_address-append_40_10", batch, err)

	return out
}

// Pinned to the current key set; the version hash is in
// prover/server/prover/provingkeys/proving-keys.lock. Regenerate with
// UPDATE_FINGERPRINTS=1 after a full key rotation.
var expectedFingerprints = map[string]fingerprint{
	"transfer_confidential_2_4":       {constraints: 57558, public: 2, matrix: "7e2f3ee8d0312cda95074000295e9f4e5f21ac440957ba109c3a9002214df3ce"},
	"transfer_ring_2_4":               {constraints: 57684, public: 2, matrix: "cd37d5786a3a296f839aa3c9961fe01f43008cd6b0fcc6c556312ca75b64c9b0"},
	"transfer_ring_authority_2_2":     {constraints: 51913, public: 2, matrix: "a957e248a8db98567953e5c9bceb203f19a0730b33fc05ce55f2e5252b46f4fb"},
	"transfer_eddsa_ring_2_4":         {constraints: 109382, public: 2, matrix: "4c2ad8a4a616ce87e983168cd99ef5c752d85bb91279ee1b9fd182c44b0776c3"},
	"merge_24_1":                      {constraints: 527430, public: 2, matrix: "468783c5c874b36f10fae8903b7bd1384e9b236560bdd15d4b5be59ba724a04f"},
	"merge_ring_24_1":                 {constraints: 526077, public: 2, matrix: "d8d1c810845eaedbe69397bfe547424638a338ada98cd8376308821c621ff289"},
	"batch_address-append_40_10":      {constraints: 421991, public: 2, matrix: "1015e3a7af5e890a0ec77c40cd8098be2da2b72ec87e445b771728ad4c3f14bc"},
	"transfer_confidential_eddsa_2_8": {constraints: 117824, public: 2, matrix: "9d54a1300063daccf4b61082cb89fe009c4f9bdb73d708eb876c8a85a92ea59f"},
}

func TestCircuitFingerprintsMatchRotatedKeys(t *testing.T) {
	got := compileFingerprints(t)

	if os.Getenv("UPDATE_FINGERPRINTS") == "1" {
		for name, fp := range got {
			fmt.Printf("\t%q: {constraints: %d, public: %d, matrix: %q},\n", name, fp.constraints, fp.public, fp.matrix)
		}
		t.Skip("UPDATE_FINGERPRINTS=1: printed current fingerprints; paste into expectedFingerprints")
	}

	for name := range got {
		if _, ok := expectedFingerprints[name]; !ok {
			t.Errorf("circuit %s has no pinned fingerprint", name)
		}
	}
	for name, want := range expectedFingerprints {
		have, ok := got[name]
		if !ok {
			t.Errorf("missing fingerprint for %s", name)
			continue
		}
		if have != want {
			t.Errorf(
				"circuit %s changed (constraints %d->%d, public %d->%d, matrix %s->%s).\n"+
					"Circuit changes require a key rotation: run "+
					"prover/server/scripts/rotate_proving_keys.sh <new-tag>, then "+
					"update expectedFingerprints (UPDATE_FINGERPRINTS=1 prints the values).",
				name, want.constraints, have.constraints, want.public, have.public, want.matrix, have.matrix,
			)
		}
	}
}
