package tee

import (
	"context"
	"crypto/hpke"
)

// Attester has unexported methods, so only package tee adds a platform.
type Attester interface {
	platform() string
	key(ctx context.Context) (hpke.PrivateKey, error)
	evidence(ctx context.Context, in evidenceRequest) (any, error)
}

type evidenceRequest struct {
	nonce      []byte
	reportData [64]byte
	publicKey  []byte
}

type Config struct {
	Attester Attester
}

type Server struct {
	key       hpke.PrivateKey
	publicKey []byte
	attester  Attester
	permits   chan struct{}
}

// maxEncryptedBody caps an encrypted request above the largest forester batch.
const maxEncryptedBody = 64<<20 + gcmTagSize

// attestationConcurrency bounds concurrent evidence requests to the platform.
const attestationConcurrency = 4

func New(ctx context.Context, config Config) (*Server, error) {
	attester := config.Attester
	key, err := attester.key(ctx)
	if err != nil {
		return nil, err
	}
	return &Server{
		key:       key,
		publicKey: key.PublicKey().Bytes(),
		attester:  attester,
		permits:   make(chan struct{}, attestationConcurrency),
	}, nil
}

func (s *Server) PublicKey() []byte { return s.publicKey }
