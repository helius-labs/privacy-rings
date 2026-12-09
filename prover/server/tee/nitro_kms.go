package tee

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/hf/nsm/request"
	"github.com/mdlayher/vsock"
)

const (
	parentCID           = 3
	parentConfigPort    = 8200
	maxParentConfig     = 64 << 10
	parentConfigTimeout = 10 * time.Second
	kmsTimeout          = 30 * time.Second
	// KMS caps CiphertextBlob and CiphertextForRecipient here.
	maxKMSCiphertext = 6144
)

// Deploy binds each key policy to one random value of its context.
const (
	seedContextKey     = "zolana-seed"
	attesterContextKey = "zolana-attester-seed"
)

var seedContextPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var kmsKeyARNPattern = regexp.MustCompile(`^arn:aws:kms:([a-z]{2}(?:-[a-z]+)+-[0-9]+):[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Unmeasured, trusted only through KMS.
type parentConfig struct {
	Ciphertext      []byte `json:"ciphertext"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	SeedContext     string `json:"seed_context"`
	// The parent sends these only to an image that names an attester key.
	AttesterCiphertext []byte `json:"attester_ciphertext,omitempty"`
	AttesterContext    string `json:"attester_context,omitempty"`
}

// sealedSeed is one key's ciphertext and the context its policy admits.
type sealedSeed struct {
	ciphertext []byte
	contextKey string
	context    string
}

type kmsDecrypter interface {
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

type kmsRelease struct {
	keyARN string
	region string
	// sealed picks this key's seed out of the parent config.
	sealed func(parentConfig) (sealedSeed, error)
	dial   func(context.Context) (net.Conn, error)
	client func(region string, credentials aws.Credentials) kmsDecrypter
}

// ParseKMSKeyARN validates an AWS KMS key ARN and returns its region.
func ParseKMSKeyARN(keyARN string) (string, error) {
	match := kmsKeyARNPattern.FindStringSubmatch(keyARN)
	if match == nil {
		return "", fmt.Errorf("nitro KMS key %q is not a key ARN", keyARN)
	}
	return match[1], nil
}

func newKMSRelease(keyARN string) (*kmsRelease, error) {
	region, err := ParseKMSKeyARN(keyARN)
	if err != nil {
		return nil, err
	}
	return &kmsRelease{keyARN: keyARN, region: region, sealed: hpkeSeed, dial: dialParent, client: newKMSClient}, nil
}

// newAttesterRelease releases the attester seed. Its key outlives an image,
// so its policy admits the release signing certificate and not one image.
func newAttesterRelease(keyARN string) (*kmsRelease, error) {
	release, err := newKMSRelease(keyARN)
	if err != nil {
		return nil, err
	}
	release.sealed = attesterSeed
	return release, nil
}

func hpkeSeed(config parentConfig) (sealedSeed, error) {
	return sealedSeed{ciphertext: config.Ciphertext, contextKey: seedContextKey, context: config.SeedContext}, nil
}

func attesterSeed(config parentConfig) (sealedSeed, error) {
	if len(config.AttesterCiphertext) == 0 {
		return sealedSeed{}, errors.New("parent config holds no attester seed")
	}
	return sealedSeed{ciphertext: config.AttesterCiphertext, contextKey: attesterContextKey, context: config.AttesterContext}, nil
}

func (r *kmsRelease) seed(ctx context.Context, attest func(*request.Attestation) ([]byte, error)) ([]byte, error) {
	config, err := r.parentConfig(ctx)
	if err != nil {
		return nil, err
	}
	sealed, err := r.sealed(config)
	if err != nil {
		return nil, err
	}
	recipient, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&recipient.PublicKey)
	if err != nil {
		return nil, err
	}
	document, err := attest(&request.Attestation{PublicKey: publicKey})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, kmsTimeout)
	defer cancel()
	credentials := aws.Credentials{
		AccessKeyID:     config.AccessKeyID,
		SecretAccessKey: config.SecretAccessKey,
		SessionToken:    config.SessionToken,
		Source:          "nitro parent",
	}
	answer, err := r.client(r.region, credentials).Decrypt(ctx, &kms.DecryptInput{
		CiphertextBlob: sealed.ciphertext,
		// KMS refuses a ciphertext made under any other key.
		KeyId:             aws.String(r.keyARN),
		EncryptionContext: map[string]string{sealed.contextKey: sealed.context},
		Recipient: &types.RecipientInfo{
			KeyEncryptionAlgorithm: types.KeyEncryptionMechanismRsaesOaepSha256,
			AttestationDocument:    document,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("KMS Decrypt: %w", err)
	}
	return openEnvelope(answer.CiphertextForRecipient, recipient)
}

// The parent closes after one newline terminated object.
func (r *kmsRelease) parentConfig(ctx context.Context) (parentConfig, error) {
	ctx, cancel := context.WithTimeout(ctx, parentConfigTimeout)
	defer cancel()
	conn, err := r.dial(ctx)
	if err != nil {
		return parentConfig{}, fmt.Errorf("parent config: %w", err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return parentConfig{}, fmt.Errorf("parent config: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(conn, maxParentConfig+1))
	if err != nil {
		return parentConfig{}, fmt.Errorf("parent config: %w", err)
	}
	if len(raw) > maxParentConfig {
		return parentConfig{}, fmt.Errorf("parent config exceeds %d bytes", maxParentConfig)
	}
	line, terminated := bytes.CutSuffix(raw, []byte("\n"))
	if !terminated {
		return parentConfig{}, errors.New("parent config is not newline terminated")
	}
	return parseParentConfig(line)
}

func parseParentConfig(line []byte) (parentConfig, error) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	var config parentConfig
	if err := decoder.Decode(&config); err != nil {
		return parentConfig{}, fmt.Errorf("parent config: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return parentConfig{}, errors.New("parent config holds more than one object")
	}
	switch {
	case len(config.Ciphertext) == 0 || len(config.Ciphertext) > maxKMSCiphertext:
		return parentConfig{}, fmt.Errorf("parent config ciphertext has %d bytes", len(config.Ciphertext))
	case config.AccessKeyID == "" || config.SecretAccessKey == "" || config.SessionToken == "":
		return parentConfig{}, errors.New("parent config lacks credentials")
	case !seedContextPattern.MatchString(config.SeedContext):
		return parentConfig{}, errors.New("parent config seed context is not 32 bytes of hex")
	case len(config.AttesterCiphertext) > maxKMSCiphertext:
		return parentConfig{}, fmt.Errorf("parent config attester ciphertext has %d bytes", len(config.AttesterCiphertext))
	case len(config.AttesterCiphertext) == 0 && config.AttesterContext != "":
		return parentConfig{}, errors.New("parent config holds an attester context without its ciphertext")
	case len(config.AttesterCiphertext) != 0 && !seedContextPattern.MatchString(config.AttesterContext):
		return parentConfig{}, errors.New("parent config attester context is not 32 bytes of hex")
	}
	return config, nil
}

func dialParent(context.Context) (net.Conn, error) {
	return vsock.Dial(parentCID, parentConfigPort, nil)
}

func newKMSClient(region string, credentials aws.Credentials) kmsDecrypter {
	return kms.New(kms.Options{
		Region: region,
		// The image routes only this host, through http.DefaultTransport's vsock dialer.
		BaseEndpoint: aws.String("https://kms." + region + ".amazonaws.com"),
		HTTPClient:   &http.Client{Transport: http.DefaultTransport},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return credentials, nil
		}),
	})
}
