package fingerprint

import (
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Proves the Ed25519 gadget with the constraint system of this checkout
// against a proving key from another revision, and verifies with that
// revision's verifying key. Set ZOLANA_KEY_COMPAT_DIR to a directory; with
// ZOLANA_KEY_COMPAT_WRITE=1 the test writes the keys there instead (run that
// on the old revision first).
func TestEd25519KeysFromOtherRevision(t *testing.T) {
	dir := os.Getenv("ZOLANA_KEY_COMPAT_DIR")
	if dir == "" {
		t.Skip("set ZOLANA_KEY_COMPAT_DIR to check key compatibility across revisions")
	}
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &ed25519Gadget{})
	if err != nil {
		t.Fatal(err)
	}
	pkPath, vkPath := filepath.Join(dir, "ed25519.pk"), filepath.Join(dir, "ed25519.vk")
	if os.Getenv("ZOLANA_KEY_COMPAT_WRITE") == "1" {
		pk, vk, err := groth16.Setup(cs)
		if err != nil {
			t.Fatal(err)
		}
		writeKey(t, pkPath, pk.WriteTo)
		writeKey(t, vkPath, vk.WriteTo)
		return
	}
	pk, vk := groth16.NewProvingKey(ecc.BN254), groth16.NewVerifyingKey(ecc.BN254)
	readKey(t, pkPath, pk.ReadFrom)
	readKey(t, vkPath, vk.ReadFrom)

	seed := sha256.Sum256([]byte("key compat seed"))
	sk := ed25519.NewKeyFromSeed(seed[:])
	message := sha256.Sum256([]byte("key compat message"))
	signature := ed25519.Sign(sk, message[:])
	var assignment ed25519Gadget
	for i, b := range sk.Public().(ed25519.PublicKey) {
		assignment.PublicKey[i] = b
	}
	for i, b := range signature {
		assignment.Signature[i] = b
	}
	for i, b := range message {
		assignment.Message[i] = b
	}
	witness, err := frontend.NewWitness(&assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	public, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cs, pk, witness)
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
}

func writeKey(t *testing.T, path string, write func(io.Writer) (int64, error)) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := write(f); err != nil {
		t.Fatal(err)
	}
}

func readKey(t *testing.T, path string, read func(io.Reader) (int64, error)) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := read(f); err != nil {
		t.Fatal(err)
	}
}
