// Package attester signs a transfer or merge proof and its statement once the
// request's inputs satisfy the circuit. The shielded pool program checks the
// signature next to the Groth16 proof.
package attester

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	bn254fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/secp256k1"
	"github.com/consensys/gnark-crypto/ecc/secp256k1/ecdsa"
	"github.com/consensys/gnark-crypto/ecc/secp256k1/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend/cs"
	"golang.org/x/crypto/sha3"
)

const (
	digestDomain = "zolana/attester/v1"
	// keyLabel separates the signing key from the HPKE key derived from the
	// same TEE secret.
	keyLabel = "zolana/attester/secp256k1/v1"
)

// Digest is SHA-256("zolana/attester/v1" || vk_delta_g2 || public_input_hash
// || proof), the message spr_interface::attester::attester_digest rebuilds on
// chain. proof is ProofBytes.
func Digest(deltaG2 [128]byte, publicInputHash [32]byte, proof []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(digestDomain))
	h.Write(deltaG2[:])
	h.Write(publicInputHash[:])
	h.Write(proof)
	return [32]byte(h.Sum(nil))
}

// ProofBytes encodes a proof as a proof instruction carries it: a || b || c,
// then commitment || commitment_pok on the in-circuit EdDSA rails. a is
// negated, the G1 points are compressed and b is the raw G2 point.
func ProofBytes(proof groth16.Proof) ([]byte, error) {
	p, ok := proof.(*groth16bn254.Proof)
	if !ok {
		return nil, errors.New("proof is not a BN254 Groth16 proof")
	}
	if len(p.Commitments) > 1 {
		return nil, fmt.Errorf("expected at most one BSB22 commitment, got %d", len(p.Commitments))
	}
	var a bn254.G1Affine
	a.Neg(&p.Ar)
	b := p.Bs.RawBytes()
	out := append(compressG1(&a), b[:]...)
	out = append(out, compressG1(&p.Krs)...)
	if len(p.Commitments) == 1 {
		out = append(out, compressG1(&p.Commitments[0])...)
		out = append(out, compressG1(&p.CommitmentPok)...)
	}
	return out, nil
}

// compressG1 is Solana's big-endian alt_bn128 compression: x, with the top bit
// set when y is the larger of the two roots.
func compressG1(point *bn254.G1Affine) []byte {
	x := point.X.Bytes()
	if point.Y.LexicographicallyLargest() {
		x[0] |= 0x80
	}
	return x[:]
}

// Signer holds the secp256k1 key the protocol config names by its attester id.
type Signer struct {
	key      ecdsa.PrivateKey
	attester [20]byte
}

// NewSigner takes the big-endian secret scalar, in [1, n-1].
func NewSigner(scalar [32]byte) (*Signer, error) {
	k := new(big.Int).SetBytes(scalar[:])
	if k.Sign() == 0 || k.Cmp(fr.Modulus()) >= 0 {
		return nil, errors.New("secp256k1 secret scalar out of range")
	}
	var public secp256k1.G1Affine
	public.ScalarMultiplicationBase(k)
	point := public.RawBytes()

	encoded := append(point[:], scalar[:]...)
	defer clear(encoded)
	signer := new(Signer)
	if _, err := signer.key.SetBytes(encoded); err != nil {
		return nil, fmt.Errorf("secp256k1 private key: %w", err)
	}
	// The attester id is keccak256(x || y)[12..32].
	keccak := sha3.NewLegacyKeccak256()
	keccak.Write(point[:])
	signer.attester = [20]byte(keccak.Sum(nil)[12:])
	return signer, nil
}

// DeriveSigner derives the key from a TEE secret, so every enclave the secret
// is released to signs as the same attester.
func DeriveSigner(secret []byte) (*Signer, error) {
	// 48 bytes keep the bias of the reduction below 2^-128.
	wide, err := hkdf.Key(sha256.New, secret, nil, keyLabel, 48)
	if err != nil {
		return nil, err
	}
	defer clear(wide)
	k := new(big.Int).SetBytes(wide)
	k.Mod(k, new(big.Int).Sub(fr.Modulus(), big.NewInt(1)))
	k.Add(k, big.NewInt(1))
	var scalar [32]byte
	defer clear(scalar[:])
	k.FillBytes(scalar[:])
	return NewSigner(scalar)
}

func (s *Signer) Attester() [20]byte { return s.attester }

// Attest signs proof and the statement of full under vk once full solves
// system.
//
// It solves system itself: a proof backend is not relied on to have checked
// the constraints, and a proof that verifies does not show it did. The
// commitment challenge of the in-circuit EdDSA rails is drawn here, after the
// request fixed every other value.
func (s *Signer) Attest(system constraint.ConstraintSystem, vk groth16.VerifyingKey, full witness.Witness, proof groth16.Proof) ([65]byte, error) {
	key, ok := vk.(*groth16bn254.VerifyingKey)
	if !ok {
		return [65]byte{}, errors.New("verifying key is not a BN254 Groth16 key")
	}
	if err := system.IsSolved(full, solver.OverrideHint(solver.GetHintID(cs.Bsb22CommitmentComputePlaceholder), randomChallenge)); err != nil {
		return [65]byte{}, fmt.Errorf("request does not satisfy the circuit: %w", err)
	}
	public, err := full.Public()
	if err != nil {
		return [65]byte{}, err
	}
	// Every transfer and merge circuit exposes the hash as its only public input.
	values, ok := public.Vector().(bn254fr.Vector)
	if !ok || len(values) != 1 {
		return [65]byte{}, errors.New("circuit does not expose exactly the public input hash")
	}
	encoded, err := ProofBytes(proof)
	if err != nil {
		return [65]byte{}, err
	}
	return s.Sign(key.G2.Delta.RawBytes(), values[0].Bytes(), encoded)
}

// randomChallenge stands in for the BSB22 commitment challenge, which gnark
// computes only while proving. A constant or request derived value would let
// a request forge the lookup argument.
func randomChallenge(modulus *big.Int, _, outputs []*big.Int) error {
	challenge, err := rand.Int(rand.Reader, modulus)
	if err != nil {
		return err
	}
	outputs[0].Set(challenge)
	return nil
}

// Sign returns r || s || recovery_id over Digest. gnark-crypto signs with a
// low s; sol_secp256k1_recover takes recovery ids 0 and 1.
//
// The signing is not constant time: gnark-crypto multiplies and inverts the
// nonce in variable time, and so does every pure-Go secp256k1 signer (decred's
// signs with ScalarBaseMultNonConst). What limits the leak is the nonce, drawn
// fresh for every signature from the key, the digest and 32 bytes of system
// entropy. Asking again for the same statement signs with another nonce, so
// timings cannot be averaged, which a deterministic RFC 6979 signer would
// allow. Do not replace this signer with a deterministic one.
func (s *Signer) Sign(deltaG2 [128]byte, publicInputHash [32]byte, proof []byte) ([65]byte, error) {
	digest := Digest(deltaG2, publicInputHash, proof)
	var out [65]byte
	for {
		v, r, sigS, err := s.key.SignForRecover(digest[:], nil)
		if err != nil {
			return out, fmt.Errorf("secp256k1 sign: %w", err)
		}
		if v > 1 {
			continue
		}
		r.FillBytes(out[:32])
		sigS.FillBytes(out[32:64])
		out[64] = byte(v)
		return out, nil
	}
}
