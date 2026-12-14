package common

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/sha256"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/ed25519"
)

type eddsaVerifyCircuit struct {
	PublicKey [32]frontend.Variable `gnark:",public"`
	Signature [64]frontend.Variable
	Message   [32]frontend.Variable `gnark:",public"`
}

func (c *eddsaVerifyCircuit) Define(api frontend.API) error {
	ed25519.Verify(api, ed25519.Inputs{PublicKey: c.PublicKey, Signature: c.Signature, Message: c.Message[:]})
	return nil
}

// The EdDSA gadget uses gnark's batch-inverse blueprint, generic R1C rows,
// hints and a BSB22 commitment. A constraint system read back from its CBOR
// encoding must re-encode to the same bytes and still prove and verify.
func TestEddsaConstraintSystemRoundTrip(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &eddsaVerifyCircuit{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var encoded bytes.Buffer
	if _, err := ccs.WriteTo(&encoded); err != nil {
		t.Fatalf("write: %v", err)
	}
	loaded := groth16.NewCS(ecc.BN254)
	if _, err := loaded.ReadFrom(bytes.NewReader(encoded.Bytes())); err != nil {
		t.Fatalf("read: %v", err)
	}
	var reencoded bytes.Buffer
	if _, err := loaded.WriteTo(&reencoded); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if !bytes.Equal(encoded.Bytes(), reencoded.Bytes()) {
		t.Fatal("constraint system changed across a CBOR round trip")
	}

	seed := sha256.Sum256([]byte("eddsa marshal round trip"))
	sk := stded25519.NewKeyFromSeed(seed[:])
	var message [32]byte
	sig := stded25519.Sign(sk, message[:])
	assignment := &eddsaVerifyCircuit{}
	for i, b := range sk.Public().(stded25519.PublicKey) {
		assignment.PublicKey[i] = b
	}
	for i, b := range sig {
		assignment.Signature[i] = b
	}
	for i, b := range message {
		assignment.Message[i] = b
	}
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	pk, vk, err := groth16.Setup(loaded)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	proof, err := groth16.Prove(loaded, pk, witness)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	public, err := witness.Public()
	if err != nil {
		t.Fatalf("public witness: %v", err)
	}
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatalf("verify: %v", err)
	}
}
