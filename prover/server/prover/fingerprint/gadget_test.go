package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/ed25519"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/x25519"
	"github.com/helius-labs/zolana/prover/server/circuits/gadget"
	"github.com/helius-labs/zolana/prover/server/prover/common"
)

type ecdhGadget struct {
	Scalar, Peer [32]frontend.Variable
	Shared       [32]frontend.Variable `gnark:",public"`
}

func (c *ecdhGadget) Define(api frontend.API) error {
	got := x25519.ECDH(api, c.Scalar, c.Peer)
	for i := range got {
		api.AssertIsEqual(got[i], c.Shared[i])
	}
	return nil
}

type generatorGadget struct {
	Scalar [32]frontend.Variable
	Public [32]frontend.Variable `gnark:",public"`
}

func (c *generatorGadget) Define(api frontend.API) error {
	got := x25519.ScalarMulGenerator(api, c.Scalar)
	for i := range got {
		api.AssertIsEqual(got[i], c.Public[i])
	}
	return nil
}

type ed25519Gadget struct {
	PublicKey [32]frontend.Variable `gnark:",public"`
	Signature [64]frontend.Variable
	Message   [32]frontend.Variable `gnark:",public"`
}

func (c *ed25519Gadget) Define(api frontend.API) error {
	ed25519.Verify(api, ed25519.Inputs{PublicKey: c.PublicKey, Signature: c.Signature, Message: c.Message[:]})
	return nil
}

// poseidonGadget covers every state width the gadget supports, inputs that are
// compile-time constants (folded S-boxes) and a variable capacity element.
type poseidonGadget struct {
	X   [16]frontend.Variable
	Out frontend.Variable `gnark:",public"`
}

func (c *poseidonGadget) Define(api frontend.API) error {
	var sum frontend.Variable = 0
	for n := 1; n <= len(c.X); n++ {
		sum = api.Add(sum, gadget.PoseidonHash(api, c.X[:n]))
	}
	sum = api.Add(sum, gadget.PoseidonHash(api, []frontend.Variable{c.X[0], 7}))
	sum = api.Add(sum, gadget.PoseidonHash(api, []frontend.Variable{5, c.X[0], 0, c.X[1]}))
	sum = api.Add(sum, gadget.PoseidonHashWithState(api, c.X[:2], c.X[2]))
	api.AssertIsEqual(sum, c.Out)
	return nil
}

type gadgetFingerprint struct {
	constraints int
	// matrix hashes the R1CS matrices with resolved coefficients and wire ids.
	// serialized hashes the whole constraint system, hint ids included.
	matrix, serialized string
}

func fingerprintGadget(t *testing.T, circuit frontend.Circuit) gadgetFingerprint {
	t.Helper()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		t.Fatal(err)
	}
	var serialized bytes.Buffer
	if _, err := cs.WriteTo(&serialized); err != nil {
		t.Fatal(err)
	}
	return gadgetFingerprint{
		constraints: cs.GetNbConstraints(),
		matrix:      matrixHash(cs),
		serialized:  fmt.Sprintf("%x", sha256.Sum256(serialized.Bytes())),
	}
}

// matrixHash is common.R1CSMatrixHash: equal hashes mean a proving key set up
// from one constraint system proves the other.
func matrixHash(cs constraint.ConstraintSystem) string {
	hash, err := common.R1CSMatrixHash(cs)
	if err != nil {
		panic(err)
	}
	return hash
}

// Pins each gadget independently of the circuits that use it.
var expectedGadgetFingerprints = map[string]gadgetFingerprint{
	"x25519_ecdh":      {constraints: 20758, matrix: "76abc85d036a5545524f4ba4e9194324abe39c31a3fa1503d539ea6389757c24", serialized: "714f348a02b1d95ea2997003539e2fc999c903719f6f5325fa437b3464b1f6c1"},
	"x25519_generator": {constraints: 5948, matrix: "e9fb1a264897a14324333153beaa1cd0c641ef4487fce46e4a4d75b66c12de20", serialized: "1ba9ead4fcc3920d2df7a5395aa4e5c28462074455bad24d6c20abdea3e3b49d"},
	"poseidon":         {constraints: 7348, matrix: "9eaec1c539433848cd75ce68d17cceba83124783bf525a1d0c4026fa5a3a96ae", serialized: "008e129d7ad9079f9e28a87c00da0d5a8bd79d001891e62f9980d8c222b7fec6"},
	"ed25519_verify":   {constraints: 50604, matrix: "bd954d4ad2bd76805bfc2105956147436d7c98f0cb87bd0b7318aee0b0b035ba", serialized: "d7ec0429624331377f2f1a735888ebf75bff84d04ca5c7c2402ef527a6f3d827"},
}

func TestGadgetFingerprints(t *testing.T) {
	got := map[string]gadgetFingerprint{
		"x25519_ecdh":      fingerprintGadget(t, &ecdhGadget{}),
		"x25519_generator": fingerprintGadget(t, &generatorGadget{}),
		"ed25519_verify":   fingerprintGadget(t, &ed25519Gadget{}),
		"poseidon":         fingerprintGadget(t, &poseidonGadget{}),
	}
	if os.Getenv("UPDATE_FINGERPRINTS") == "1" {
		for name, fp := range got {
			fmt.Printf("\t%q: {constraints: %d, matrix: %q, serialized: %q},\n", name, fp.constraints, fp.matrix, fp.serialized)
		}
		t.Skip("UPDATE_FINGERPRINTS=1: printed current gadget fingerprints")
	}
	for name, want := range expectedGadgetFingerprints {
		if have := got[name]; have != want {
			t.Errorf("gadget %s changed: %+v -> %+v", name, want, have)
		}
	}
}
