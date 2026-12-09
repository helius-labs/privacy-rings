package attester

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/secp256k1/ecdsa"
	"github.com/consensys/gnark-crypto/ecc/secp256k1/fr"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"golang.org/x/crypto/sha3"

	"github.com/helius-labs/zolana/prover/server/prover/request"
	transfer "github.com/helius-labs/zolana/prover/server/prover/transfer_eddsa"
)

func mustHex(t *testing.T, value string, size int) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil || len(decoded) != size {
		t.Fatalf("%q is not %d bytes hex", value, size)
	}
	return decoded
}

// recoverAttester mirrors the program's check: a low s, recovery id 0 or 1,
// and keccak256(x || y)[12..32] of the recovered key.
func recoverAttester(t *testing.T, digest [32]byte, signature []byte) [20]byte {
	t.Helper()
	s := new(big.Int).SetBytes(signature[32:64])
	if signature[64] > 1 || s.Sign() == 0 || s.Cmp(new(big.Int).Rsh(fr.Modulus(), 1)) > 0 {
		t.Fatalf("signature is not canonical: %x", signature)
	}
	var public ecdsa.PublicKey
	if err := public.RecoverFrom(digest[:], uint(signature[64]), new(big.Int).SetBytes(signature[:32]), s); err != nil {
		t.Fatal(err)
	}
	keccak := sha3.NewLegacyKeccak256()
	keccak.Write(public.Bytes())
	return [20]byte(keccak.Sum(nil)[12:])
}

func TestSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../test-vectors/attester.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		SecretKey       string `json:"secretKey"`
		AttesterID      string `json:"attesterId"`
		VkDeltaG2       string `json:"vkDeltaG2"`
		PublicInputHash string `json:"publicInputHash"`
		Proof           string `json:"proof"`
		Digest          string `json:"digest"`
		Signature       string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner([32]byte(mustHex(t, vector.SecretKey, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if id := signer.Attester(); hex.EncodeToString(id[:]) != vector.AttesterID {
		t.Fatalf("attester id %x, want %s", id, vector.AttesterID)
	}
	delta := [128]byte(mustHex(t, vector.VkDeltaG2, 128))
	hash := [32]byte(mustHex(t, vector.PublicInputHash, 32))
	proof := mustHex(t, vector.Proof, 192)
	digest := Digest(delta, hash, proof)
	if hex.EncodeToString(digest[:]) != vector.Digest {
		t.Fatalf("digest %x, want %s", digest, vector.Digest)
	}
	signature, err := signer.Sign(delta, hash, proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, signature := range [][]byte{mustHex(t, vector.Signature, 65), signature[:]} {
		if got := recoverAttester(t, digest, signature); got != signer.Attester() {
			t.Fatalf("recovered attester %x, want %s", got, vector.AttesterID)
		}
	}
}

func TestDeriveSignerIsDeterministicPerSecret(t *testing.T) {
	derive := func(fill byte) [20]byte {
		signer, err := DeriveSigner(bytes.Repeat([]byte{fill}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return signer.Attester()
	}
	if derive(1) != derive(1) {
		t.Fatal("one secret derived two attesters")
	}
	if derive(1) == derive(2) {
		t.Fatal("two secrets derived one attester")
	}
}

// TestAttestSignsOnlyASolvedRequest runs a runtime-authorized rail and an
// in-circuit EdDSA rail, whose commitment challenge Attest supplies.
func TestAttestSignsOnlyASolvedRequest(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles two transfer circuits")
	}
	signer, err := NewSigner([32]byte(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	// Attest reads only delta and signs whatever proof it is given, so no
	// setup is run.
	var vk groth16bn254.VerifyingKey
	var proof groth16bn254.Proof
	_, _, proof.Ar, vk.G2.Delta = bn254.Generators()
	proof.Krs, proof.Bs = proof.Ar, vk.G2.Delta
	proofBytes, err := ProofBytes(&proof)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		fixture string
		compile func() (constraint.ConstraintSystem, error)
		// tamper changes one value of the body.
		from, to string
	}{
		{
			fixture: "../request/testdata/transfer-2x2.json",
			compile: func() (constraint.ConstraintSystem, error) {
				return transfer.R1CSTransfer(2, 2, transfer.ConfidentialVariant)
			},
			from: `"domain":"0x0000000000000000000000000000000000000000000000000000000000000003"`,
			to:   `"domain":"0x0000000000000000000000000000000000000000000000000000000000000004"`,
		},
		{
			fixture: "../transfer_eddsa/testdata/confidential-eddsa-2x8.json",
			compile: func() (constraint.ConstraintSystem, error) { return transfer.R1CSConfidentialEddsaTransfer(2, 8) },
		},
	} {
		body, err := os.ReadFile(test.fixture)
		if err != nil {
			t.Fatal(err)
		}
		system, err := test.compile()
		if err != nil {
			t.Fatal(err)
		}
		attest := func(body string) ([65]byte, [32]byte, error) {
			req, err := request.Parse([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			full, err := req.Witness()
			if err != nil {
				t.Fatal(err)
			}
			public, err := full.Public()
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := public.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			signature, err := signer.Attest(system, &vk, full, &proof)
			return signature, [32]byte(encoded[len(encoded)-32:]), err
		}
		signature, hash, err := attest(string(body))
		if err != nil {
			t.Fatalf("%s: %v", test.fixture, err)
		}
		if got := recoverAttester(t, Digest(vk.G2.Delta.RawBytes(), hash, proofBytes), signature[:]); got != signer.Attester() {
			t.Fatalf("%s: recovered attester %x", test.fixture, got)
		}
		if test.from == "" {
			continue
		}
		if !strings.Contains(string(body), test.from) {
			t.Fatalf("%s does not hold %s", test.fixture, test.from)
		}
		if _, _, err := attest(strings.Replace(string(body), test.from, test.to, 1)); err == nil {
			t.Fatalf("%s: signed a request that does not satisfy the circuit", test.fixture)
		}
	}
}

// TestProofBytesMatchTheInstructionEncoding pins the layout and the sign bit of
// the compressed points: the generator has y = 2, the smaller root.
func TestProofBytesMatchTheInstructionEncoding(t *testing.T) {
	var proof groth16bn254.Proof
	_, _, g1, g2 := bn254.Generators()
	proof.Ar, proof.Bs = g1, g2
	proof.Krs.Neg(&g1)
	encoded, err := ProofBytes(&proof)
	if err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 32)
	one[31] = 1
	flagged := bytes.Clone(one)
	flagged[0] = 0x80
	b := g2.RawBytes()
	// a is negated, so -a = -G carries the flag and c = -G does too.
	want := append(append(bytes.Clone(flagged), b[:]...), flagged...)
	if !bytes.Equal(encoded, want) {
		t.Fatalf("proof bytes %x, want %x", encoded, want)
	}
	proof.Commitments = []bn254.G1Affine{g1}
	proof.CommitmentPok = g1
	encoded, err = ProofBytes(&proof)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded[192:], append(bytes.Clone(one), one...)) {
		t.Fatalf("commitment bytes %x", encoded[192:])
	}
}
