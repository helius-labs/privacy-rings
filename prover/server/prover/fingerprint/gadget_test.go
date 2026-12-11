package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/ed25519"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/x25519"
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
	matrix := sha256.New()
	internal, secret, public := cs.GetNbVariables()
	fmt.Fprintf(matrix, "%d %d %d\n", internal, secret, public)
	resolver := cs.(constraint.Resolver)
	for _, c := range cs.(constraint.R1CS[constraint.U64]).GetR1Cs() {
		for _, le := range []constraint.LinearExpression{c.L, c.R, c.O} {
			for _, term := range le {
				binary.Write(matrix, binary.LittleEndian, term.VID)
				matrix.Write([]byte(resolver.CoeffToString(int(term.CID))))
			}
			matrix.Write([]byte{'|'})
		}
		matrix.Write([]byte{'\n'})
	}
	return gadgetFingerprint{
		constraints: cs.GetNbConstraints(),
		matrix:      hex.EncodeToString(matrix.Sum(nil)),
		serialized:  fmt.Sprintf("%x", sha256.Sum256(serialized.Bytes())),
	}
}

// Pins each gadget independently of the circuits that use it.
var expectedGadgetFingerprints = map[string]gadgetFingerprint{
	"x25519_ecdh":      {constraints: 21251, matrix: "06a3718c9ce289a3236303f02338adbd0156463fd98f2e2740dbc559b6e52d0e", serialized: "b8f330cdd3789719698fb9cce51896f1ce3f8d1bf6c4b1b992e1d252552af5b3"},
	"x25519_generator": {constraints: 6018, matrix: "b9a16fb79880a5bd5d0e7d07dd469e12ab9c6742e5843bbef05fbdfea3c5f3ec", serialized: "07178513640709c280a4f9f48e47480ee11728bd8de98abc3384db45b8035ad2"},
	"ed25519_verify":   {constraints: 51230, matrix: "04175b886836fb549685d5eaa24d559e3ec81be17c05e229ee7df6782ee6d915", serialized: "0647dfacd5fcf48657b094a2ddab37099b8a3fad3ff30fa0295836a054fa26b8"},
}

func TestGadgetFingerprints(t *testing.T) {
	got := map[string]gadgetFingerprint{
		"x25519_ecdh":      fingerprintGadget(t, &ecdhGadget{}),
		"x25519_generator": fingerprintGadget(t, &generatorGadget{}),
		"ed25519_verify":   fingerprintGadget(t, &ed25519Gadget{}),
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
