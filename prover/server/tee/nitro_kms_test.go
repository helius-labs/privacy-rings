package tee

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/hf/nsm/request"
	"github.com/hf/nsm/response"
)

const (
	testKMSKey       = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testSeedContext  = "5555555555555555555555555555555555555555555555555555555555555555"
	testCredentials  = `"access_key_id":"AKIA","secret_access_key":"secret","session_token":"token","seed_context":"` + testSeedContext + `"`
	testParentConfig = `{"ciphertext":"AQID",` + testCredentials + `}`

	testAttesterKey     = "arn:aws:kms:eu-west-1:111122223333:key/9876fedc-98fe-76dc-54ba-9876543210fe"
	testAttesterContext = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// The parent config of an image that names an attester key.
	testAttestingParentConfig = `{"ciphertext":"AQID",` + testCredentials + `,"attester_ciphertext":"BAUG","attester_context":"` + testAttesterContext + `"}`
)

func parentSends(payload []byte) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		enclave, parent := net.Pipe()
		go func() {
			parent.Write(payload)
			parent.Close()
		}()
		return enclave, nil
	}
}

func TestParentConfig(t *testing.T) {
	release := &kmsRelease{dial: parentSends([]byte(testParentConfig + "\n"))}
	config, err := release.parentConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := parentConfig{
		Ciphertext:      []byte{1, 2, 3},
		AccessKeyID:     "AKIA",
		SecretAccessKey: "secret",
		SessionToken:    "token",
		SeedContext:     testSeedContext,
	}
	if !reflect.DeepEqual(config, want) {
		t.Fatalf("config %+v", config)
	}
}

func TestParentConfigRejects(t *testing.T) {
	edit := func(from, to string) string { return strings.Replace(testParentConfig, from, to, 1) + "\n" }
	for name, tc := range map[string]struct {
		payload string
		want    string
	}{
		"oversized":                {testParentConfig + strings.Repeat(" ", maxParentConfig) + "\n", "exceeds"},
		"unterminated":             {testParentConfig, "not newline terminated"},
		"two objects":              {testParentConfig + testParentConfig + "\n", "more than one object"},
		"key_id":                   {edit(`{`, `{"key_id":"`+testKMSKey+`",`), `unknown field "key_id"`},
		"region":                   {edit(`{`, `{"region":"eu-central-1",`), `unknown field "region"`},
		"bad base64":               {edit("AQID", "!!"), "parent config"},
		"no ciphertext":            {edit("AQID", ""), "ciphertext has 0 bytes"},
		"long ciphertext":          {edit("AQID", base64.StdEncoding.EncodeToString(make([]byte, maxKMSCiphertext+1))), "ciphertext has 6145 bytes"},
		"no token":                 {edit(`"token"`, `""`), "lacks credentials"},
		"no context":               {edit(testSeedContext, ""), "seed context"},
		"short context":            {edit(testSeedContext, testSeedContext[2:]), "seed context"},
		"upper context":            {edit(testSeedContext, strings.ToUpper("ab"+testSeedContext[2:])), "seed context"},
		"attester context alone":   {edit(`}`, `,"attester_context":"`+testAttesterContext+`"}`), "attester context without its ciphertext"},
		"attester without context": {edit(`}`, `,"attester_ciphertext":"BAUG"}`), "attester context is not"},
		"short attester context":   {edit(`}`, `,"attester_ciphertext":"BAUG","attester_context":"aa"}`), "attester context is not"},
		"long attester ciphertext": {edit(`}`, `,"attester_ciphertext":"`+base64.StdEncoding.EncodeToString(make([]byte, maxKMSCiphertext+1))+`","attester_context":"`+testAttesterContext+`"}`), "attester ciphertext has 6145 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			release := &kmsRelease{dial: parentSends([]byte(tc.payload))}
			if _, err := release.parentConfig(context.Background()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParentConfigTimesOut(t *testing.T) {
	silent := func(context.Context) (net.Conn, error) {
		enclave, parent := net.Pipe()
		t.Cleanup(func() { parent.Close() })
		return enclave, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := (&kmsRelease{dial: silent}).parentConfig(ctx); !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
		t.Fatalf("err %v", err)
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestKMSClientTargetsTheRoutedHost(t *testing.T) {
	client := newKMSClient("eu-central-1", aws.Credentials{}).(*kms.Client)
	if endpoint := aws.ToString(client.Options().BaseEndpoint); endpoint != "https://kms.eu-central-1.amazonaws.com" {
		t.Fatalf("endpoint %s", endpoint)
	}
	httpClient, ok := client.Options().HTTPClient.(*http.Client)
	if !ok || httpClient.Transport != http.DefaultTransport {
		t.Fatalf("KMS HTTPClient does not use http.DefaultTransport: %#v", client.Options().HTTPClient)
	}
}

func TestNitroKeySource(t *testing.T) {
	for _, source := range []string{"boot\n", "boot"} {
		if n, err := newNitro(&fakeNSM{}, source, ""); err != nil || n.release != nil {
			t.Fatalf("source %q nitro %+v err %v", source, n, err)
		}
	}
	if _, err := newNitro(&fakeNSM{}, "boot", testKMSKey); err == nil {
		t.Fatal("boot accepted a KMS key")
	}
	n, err := newNitro(&fakeNSM{}, "kms\n", testKMSKey+"\n")
	if err != nil || n.release.keyARN != testKMSKey || n.release.region != "eu-central-1" {
		t.Fatalf("nitro %+v err %v", n, err)
	}
	for _, source := range []string{"", "KMS", "kms boot", "fallback"} {
		if _, err := newNitro(&fakeNSM{}, source, testKMSKey); err == nil {
			t.Fatalf("source %q accepted", source)
		}
	}
	if _, err := newNitro(&fakeNSM{}, "kms", ""); err == nil || !strings.Contains(err.Error(), "nitro KMS key") {
		t.Fatalf("err %v", err)
	}
}

func TestKMSReleaseRequiresAKeyARN(t *testing.T) {
	for _, keyARN := range []string{
		"",
		"1234abcd-12ab-34cd-56ef-1234567890ab",
		"arn:aws:kms:eu-central-1:111122223333:alias/prover",
		"arn:aws:kms:eu-central-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
		"arn:aws:kms:eu-central-1:11112222333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		"arn:aws-cn:kms:cn-north-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		"arn:aws:kms:eu-central-1.evil.com:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		testKMSKey + "\nx",
	} {
		if _, err := newKMSRelease(keyARN); err == nil {
			t.Fatalf("%q accepted", keyARN)
		}
	}
}

// attestingNSM echoes the requested public key as the document.
type attestingNSM struct {
	requests []*request.Attestation
}

func (a *attestingNSM) Send(r request.Request) (response.Response, error) {
	attestation := r.(*request.Attestation)
	a.requests = append(a.requests, attestation)
	return response.Response{Attestation: &response.Attestation{Document: attestation.PublicKey}}, nil
}

type fakeKMS struct {
	t    *testing.T
	seed []byte
	err  error
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	if aws.ToString(in.KeyId) != testKMSKey || !bytes.Equal(in.CiphertextBlob, []byte{1, 2, 3}) ||
		in.Recipient == nil || in.Recipient.KeyEncryptionAlgorithm != types.KeyEncryptionMechanismRsaesOaepSha256 {
		f.t.Fatalf("Decrypt input %+v", in)
	}
	recipient, err := x509.ParsePKIXPublicKey(in.Recipient.AttestationDocument)
	if err != nil {
		f.t.Fatal(err)
	}
	if recipient.(*rsa.PublicKey).N.BitLen() != 2048 {
		f.t.Fatalf("recipient has %d bits", recipient.(*rsa.PublicKey).N.BitLen())
	}
	envelope := sealEnvelope(f.t, recipient.(*rsa.PublicKey), f.seed).marshal(f.t)
	return &kms.DecryptOutput{CiphertextForRecipient: envelope}, nil
}

func kmsNitro(t *testing.T, kmsErr error) (*nitro, *attestingNSM) {
	t.Helper()
	nsm := &attestingNSM{}
	n, err := newNitro(nsm, "kms\n", testKMSKey+"\n")
	if err != nil {
		t.Fatal(err)
	}
	n.release.dial = parentSends([]byte(testParentConfig + "\n"))
	n.release.client = func(region string, credentials aws.Credentials) kmsDecrypter {
		if region != "eu-central-1" || credentials.AccessKeyID != "AKIA" || credentials.SessionToken != "token" {
			t.Fatalf("region %s credentials %+v", region, credentials)
		}
		return &fakeKMS{t: t, seed: bytes.Repeat([]byte{0x5e}, seedSize), err: kmsErr}
	}
	return n, nsm
}

func TestNitroKMSReleaseSharesOneKey(t *testing.T) {
	first, nsm := kmsNitro(t, nil)
	second, _ := kmsNitro(t, nil)
	a, err := New(context.Background(), Config{Attester: first})
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(context.Background(), Config{Attester: second})
	if err != nil {
		t.Fatal(err)
	}
	derived, err := deriveKey(bytes.Repeat([]byte{0x5e}, seedSize))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) || !bytes.Equal(a.PublicKey(), derived.PublicKey().Bytes()) {
		t.Fatalf("keys %x %x, derived %x", a.PublicKey(), b.PublicKey(), derived.PublicKey().Bytes())
	}
	if len(nsm.requests) != 1 || nsm.requests[0].Nonce != nil || nsm.requests[0].UserData != nil {
		t.Fatalf("NSM requests %+v", nsm.requests)
	}
}

func TestNitroKMSReleaseFailsClosed(t *testing.T) {
	n, _ := kmsNitro(t, errors.New("AccessDeniedException"))
	if _, err := New(context.Background(), Config{Attester: n}); err == nil || !strings.Contains(err.Error(), "KMS key release: KMS Decrypt: AccessDeniedException") {
		t.Fatalf("err %v", err)
	}

	n, _ = kmsNitro(t, nil)
	n.release.dial = func(context.Context) (net.Conn, error) { return nil, errors.New("connection reset") }
	if _, err := New(context.Background(), Config{Attester: n}); err == nil || !strings.Contains(err.Error(), "parent config: connection reset") {
		t.Fatalf("err %v", err)
	}

	refused, _ := kmsNitro(t, nil)
	refused.nsm = &fakeNSM{answer: response.Response{Error: response.ECInvalidArgument}}
	refused.release.client = func(string, aws.Credentials) kmsDecrypter { t.Fatal("KMS called without a document"); return nil }
	if _, err := New(context.Background(), Config{Attester: refused}); err == nil || !strings.Contains(err.Error(), "NSM attestation") {
		t.Fatalf("err %v", err)
	}
}

type recordingKMS struct {
	inputs []*kms.DecryptInput
}

func (r *recordingKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	r.inputs = append(r.inputs, in)
	return nil, errors.New("recorded")
}

func TestNitroKMSDecryptNamesTheMeasuredKey(t *testing.T) {
	n, _ := kmsNitro(t, nil)
	recorder := &recordingKMS{}
	n.release.client = func(string, aws.Credentials) kmsDecrypter { return recorder }
	if _, err := New(context.Background(), Config{Attester: n}); err == nil {
		t.Fatal("recorded Decrypt released a key")
	}
	if len(recorder.inputs) != 1 || aws.ToString(recorder.inputs[0].KeyId) != testKMSKey {
		t.Fatalf("Decrypt inputs %+v", recorder.inputs)
	}
	if got := recorder.inputs[0].EncryptionContext; !reflect.DeepEqual(got, map[string]string{"zolana-seed": testSeedContext}) {
		t.Fatalf("Decrypt context %v", got)
	}
}

func TestNitroKMSRefusesAParentKeyID(t *testing.T) {
	n, _ := kmsNitro(t, nil)
	other := `{"key_id":"arn:aws:kms:eu-central-1:444455556666:key/1234abcd-12ab-34cd-56ef-1234567890ab",` + testParentConfig[1:]
	n.release.dial = parentSends([]byte(other + "\n"))
	n.release.client = func(string, aws.Credentials) kmsDecrypter { t.Fatal("KMS called with a parent key_id"); return nil }
	if _, err := New(context.Background(), Config{Attester: n}); err == nil || !strings.Contains(err.Error(), `unknown field "key_id"`) {
		t.Fatalf("err %v", err)
	}
}

// seedsByKey answers each key with its own seed and records what it was asked.
type seedsByKey struct {
	t      *testing.T
	seeds  map[string][]byte
	inputs []*kms.DecryptInput
}

func (k *seedsByKey) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	k.inputs = append(k.inputs, in)
	seed, ok := k.seeds[aws.ToString(in.KeyId)]
	if !ok {
		return nil, errors.New("NotFoundException")
	}
	recipient, err := x509.ParsePKIXPublicKey(in.Recipient.AttestationDocument)
	if err != nil {
		k.t.Fatal(err)
	}
	return &kms.DecryptOutput{CiphertextForRecipient: sealEnvelope(k.t, recipient.(*rsa.PublicKey), seed).marshal(k.t)}, nil
}

func attesterRelease(t *testing.T, parent string, client kmsDecrypter) *kmsRelease {
	t.Helper()
	release, err := newAttesterRelease(testAttesterKey)
	if err != nil {
		t.Fatal(err)
	}
	release.dial = parentSends([]byte(parent + "\n"))
	release.client = func(region string, _ aws.Credentials) kmsDecrypter {
		if region != "eu-west-1" {
			t.Fatalf("attester key region %s", region)
		}
		return client
	}
	return release
}

// The attester seed comes from its own key, ciphertext and context, so the
// key that seals one image's HPKE seed never decides who signs proofs.
func TestAttesterSeedReleaseUsesItsOwnKey(t *testing.T) {
	attesterSeed := bytes.Repeat([]byte{0xa7}, seedSize)
	client := &seedsByKey{t: t, seeds: map[string][]byte{
		testKMSKey:      bytes.Repeat([]byte{0x5e}, seedSize),
		testAttesterKey: attesterSeed,
	}}
	nsm := &attestingNSM{}
	seed, err := releaseAttesterSeed(context.Background(), nsm, attesterRelease(t, testAttestingParentConfig, client))
	if err != nil || !bytes.Equal(seed, attesterSeed) {
		t.Fatalf("seed %x, %v", seed, err)
	}
	if len(client.inputs) != 1 {
		t.Fatalf("Decrypt inputs %+v", client.inputs)
	}
	in := client.inputs[0]
	if aws.ToString(in.KeyId) != testAttesterKey || !bytes.Equal(in.CiphertextBlob, []byte{4, 5, 6}) {
		t.Fatalf("Decrypt input %+v", in)
	}
	if !reflect.DeepEqual(in.EncryptionContext, map[string]string{"zolana-attester-seed": testAttesterContext}) {
		t.Fatalf("Decrypt context %v", in.EncryptionContext)
	}
	if len(nsm.requests) != 1 || nsm.requests[0].Nonce != nil || nsm.requests[0].UserData != nil {
		t.Fatalf("NSM requests %+v", nsm.requests)
	}

	// The HPKE release of the same parent config still asks only its own key.
	n, _ := kmsNitro(t, nil)
	n.release.dial = parentSends([]byte(testAttestingParentConfig + "\n"))
	n.release.client = func(string, aws.Credentials) kmsDecrypter { return client }
	if _, err := New(context.Background(), Config{Attester: n}); err != nil {
		t.Fatal(err)
	}
	in = client.inputs[1]
	if aws.ToString(in.KeyId) != testKMSKey || !bytes.Equal(in.CiphertextBlob, []byte{1, 2, 3}) ||
		!reflect.DeepEqual(in.EncryptionContext, map[string]string{"zolana-seed": testSeedContext}) {
		t.Fatalf("HPKE Decrypt input %+v", in)
	}
}

func TestAttesterSeedReleaseFailsClosed(t *testing.T) {
	never := &seedsByKey{t: t}
	// A parent that sends no attester seed gets no fallback to the HPKE seed.
	_, err := releaseAttesterSeed(context.Background(), &attestingNSM{}, attesterRelease(t, testParentConfig, never))
	if err == nil || !strings.Contains(err.Error(), "KMS attester key release: parent config holds no attester seed") || len(never.inputs) != 0 {
		t.Fatalf("err %v, Decrypt inputs %d", err, len(never.inputs))
	}
	_, err = releaseAttesterSeed(context.Background(), &attestingNSM{}, attesterRelease(t, testAttestingParentConfig, never))
	if err == nil || !strings.Contains(err.Error(), "KMS attester key release: KMS Decrypt: NotFoundException") {
		t.Fatalf("err %v", err)
	}
	if _, err := newAttesterRelease("alias/attester"); err == nil {
		t.Fatal("an alias named the attester key")
	}
}
