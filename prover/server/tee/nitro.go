package tee

import (
	"context"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/hf/nsm"
	"github.com/hf/nsm/request"
	"github.com/hf/nsm/response"
)

type nsmSession interface {
	Send(request.Request) (response.Response, error)
}

type nitro struct {
	nsm     nsmSession
	release *kmsRelease
}

type nitroEvidence struct {
	Document string `json:"document"`
}

// NewNitro attests from an AWS Nitro Enclave through the Nitro Secure Module at /dev/nsm.
func NewNitro(keySource, kmsKeyARN string) (Attester, error) {
	session, err := nsm.OpenDefaultSession()
	if err != nil {
		return nil, fmt.Errorf("nitro secure module: %w", err)
	}
	return newNitro(session, keySource, kmsKeyARN)
}

// NitroAttesterSeed releases the seed of the key that signs proofs: sealed,
// the ciphertext the measured image carries, decrypted under the KMS key it
// names, which holds nothing else. Every image carries the same ciphertext, so
// a new image signs as the same attester. kmsKeyARN is the image's own key: it
// names the KMS region, and its parent supplies the credentials.
func NitroAttesterSeed(ctx context.Context, kmsKeyARN string, sealed []byte) ([]byte, error) {
	session, err := nsm.OpenDefaultSession()
	if err != nil {
		return nil, fmt.Errorf("nitro secure module: %w", err)
	}
	defer session.Close()
	release, err := newKMSRelease(strings.TrimSpace(kmsKeyARN))
	if err != nil {
		return nil, err
	}
	release.sealed = sealed
	return releaseAttesterSeed(ctx, session, release)
}

func releaseAttesterSeed(ctx context.Context, session nsmSession, release *kmsRelease) ([]byte, error) {
	if len(release.sealed) == 0 {
		return nil, errors.New("the image carries no attester seed")
	}
	seed, err := release.seed(ctx, (&nitro{nsm: session}).attest)
	if err != nil {
		return nil, fmt.Errorf("KMS attester key release: %w", err)
	}
	return seed, nil
}

func newNitro(session nsmSession, keySource, kmsKeyARN string) (*nitro, error) {
	switch strings.TrimSpace(keySource) {
	case "boot":
		if strings.TrimSpace(kmsKeyARN) != "" {
			return nil, errors.New("nitro key source boot takes no KMS key")
		}
		return &nitro{nsm: session}, nil
	case "kms":
		release, err := newKMSRelease(strings.TrimSpace(kmsKeyARN))
		if err != nil {
			return nil, err
		}
		return &nitro{nsm: session, release: release}, nil
	default:
		return nil, fmt.Errorf("nitro key source %q is neither kms nor boot", keySource)
	}
}

func (n *nitro) platform() string { return "aws-nitro" }

func (n *nitro) key(ctx context.Context) (hpke.PrivateKey, error) {
	if n.release == nil {
		kem, _, _ := suite()
		return kem.GenerateKey()
	}
	seed, err := n.release.seed(ctx, n.attest)
	if err != nil {
		return nil, fmt.Errorf("KMS key release: %w", err)
	}
	defer clear(seed)
	return deriveKey(seed)
}

func (n *nitro) evidence(_ context.Context, in evidenceRequest) (any, error) {
	document, err := n.attest(&request.Attestation{
		UserData:  in.reportData[:],
		Nonce:     in.nonce,
		PublicKey: in.publicKey,
	})
	if err != nil {
		return nil, err
	}
	return nitroEvidence{Document: hex.EncodeToString(document)}, nil
}

func (n *nitro) attest(r *request.Attestation) ([]byte, error) {
	answer, err := n.nsm.Send(r)
	if err != nil {
		return nil, fmt.Errorf("NSM attestation: %w", err)
	}
	if answer.Error != "" {
		return nil, fmt.Errorf("NSM attestation: %s", answer.Error)
	}
	if answer.Attestation == nil || len(answer.Attestation.Document) == 0 {
		return nil, errors.New("NSM returned no attestation document")
	}
	return answer.Attestation.Document, nil
}
