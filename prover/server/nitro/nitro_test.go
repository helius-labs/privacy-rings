package nitro

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/helius-labs/zolana/prover/server/prover/common"
	"github.com/helius-labs/zolana/prover/server/prover/provingkeys"
)

const (
	testKMSKeyARN         = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testAttesterKMSKeyARN = "arn:aws:kms:eu-central-1:111122223333:key/9876fedc-98fe-76dc-54ba-9876543210fe"
)

func TestKeysTmpfsHoldsEveryServedKeyPlusLargest(t *testing.T) {
	manifest, err := provingkeys.Load()
	if err != nil {
		t.Fatal(err)
	}
	var total, largest int64
	var count int
	for name, entry := range manifest.Keys {
		if !strings.HasPrefix(name, "transfer_") && !strings.HasPrefix(name, "merge_") {
			continue
		}
		count++
		total += entry.Size
		if entry.Size > largest {
			largest = entry.Size
		}
	}
	if count == 0 {
		t.Fatal("lockfile has no transfer_ or merge_ keys")
	}
	limitBytes := int64(KeysTmpfsMiB) * 1024 * 1024
	needBytes := total + largest
	if needBytes > limitBytes {
		t.Fatalf("KeysTmpfsMiB=%d (%d B) is smaller than served keys + largest atomic .tmp copy (%d B across %d keys)",
			KeysTmpfsMiB, limitBytes, needBytes, count)
	}
}

func TestBuildConfigAndRoutes(t *testing.T) {
	cfg, err := BuildConfig(BuildInput{
		Backend:       BackendAeglosCPU,
		Concurrency:   4,
		KeySource:     KeySourceKMS,
		KMSKeyARN:     testKMSKeyARN,
		IndexerURL:    "https://photon.mainnet.example.com:8443/v1",
		RequestTiming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantKeyHost := strings.TrimPrefix(common.DefaultProvingKeysBaseURL, "https://")
	wantRoutes := []Route{
		{Host: wantKeyHost, Port: 443, VsockPort: 8001},
		{Host: "photon.mainnet.example.com", Port: 8443, VsockPort: 8002},
		{Host: "kms.eu-central-1.amazonaws.com", Port: 443, VsockPort: 8003},
	}
	if !reflect.DeepEqual(cfg.Routes, wantRoutes) {
		t.Fatalf("routes %+v, want %+v", cfg.Routes, wantRoutes)
	}

	raw, err := MarshalConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed, cfg) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsed, cfg)
	}
}

// The attester key and its seed ciphertext are measured with the image and
// add no route: the key shares the HPKE key's KMS endpoint.
func TestBuildConfigAttesterKey(t *testing.T) {
	in := BuildInput{
		Backend: BackendGnark, Concurrency: 2, KeySource: KeySourceKMS, KMSKeyARN: testKMSKeyARN,
		AttesterKMSKeyARN: testAttesterKMSKeyARN, AttesterSeed: []byte{4, 5, 6},
	}
	cfg, err := BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	wantRoutes := []Route{
		{Host: strings.TrimPrefix(common.DefaultProvingKeysBaseURL, "https://"), Port: 443, VsockPort: 8001},
		{Host: "kms.eu-central-1.amazonaws.com", Port: 443, VsockPort: 8002},
	}
	if !reflect.DeepEqual(cfg.Routes, wantRoutes) {
		t.Fatalf("routes %+v", cfg.Routes)
	}
	raw, err := MarshalConfig(cfg)
	if err != nil ||
		!strings.Contains(string(raw), `"attester_kms_key_arn": "`+testAttesterKMSKeyARN+`"`) ||
		!strings.Contains(string(raw), `"attester_seed": "BAUG"`) {
		t.Fatalf("config %s, %v", raw, err)
	}
	if parsed, err := ParseConfig(raw); err != nil || !reflect.DeepEqual(parsed, cfg) {
		t.Fatalf("parsed %+v, %v", parsed, err)
	}

	// An image without an attester measures as it did before.
	in.AttesterKMSKeyARN, in.AttesterSeed = "", nil
	cfg, err = BuildConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err = MarshalConfig(cfg); err != nil || strings.Contains(string(raw), "attester") {
		t.Fatalf("config %s, %v", raw, err)
	}
}

func TestBuildConfigBootOnly(t *testing.T) {
	cfg, err := BuildConfig(BuildInput{
		Backend:     BackendGnark,
		Concurrency: 2,
		KeySource:   KeySourceBoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routes) != 1 || cfg.Routes[0].VsockPort != 8001 || cfg.Routes[0].Port != 443 {
		t.Fatalf("unexpected boot routes: %+v", cfg.Routes)
	}
}

func TestBuildConfigRejectsBadInputs(t *testing.T) {
	base := BuildInput{
		Backend:     BackendGnark,
		Concurrency: 2,
		KeySource:   KeySourceBoot,
	}
	cases := map[string]func(BuildInput) BuildInput{
		"unknown backend":      func(b BuildInput) BuildInput { b.Backend = "gpu"; return b },
		"zero concurrency":     func(b BuildInput) BuildInput { b.Concurrency = 0; return b },
		"over max concurrency": func(b BuildInput) BuildInput { b.Concurrency = 100; return b },
		"unknown key_source":   func(b BuildInput) BuildInput { b.KeySource = "other"; return b },
		"boot with kms key":    func(b BuildInput) BuildInput { b.KMSKeyARN = testKMSKeyARN; return b },
		"kms without key":      func(b BuildInput) BuildInput { b.KeySource = KeySourceKMS; return b },
		"kms invalid arn":      func(b BuildInput) BuildInput { b.KeySource = KeySourceKMS; b.KMSKeyARN = "not-an-arn"; return b },
		"boot with attester key": func(b BuildInput) BuildInput {
			b.AttesterKMSKeyARN, b.AttesterSeed = testAttesterKMSKeyARN, []byte{4}
			return b
		},
		"attester key without seed": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterKMSKeyARN = KeySourceKMS, testKMSKeyARN, testAttesterKMSKeyARN
			return b
		},
		"attester seed without key": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterSeed = KeySourceKMS, testKMSKeyARN, []byte{4}
			return b
		},
		"attester seed over the KMS cap": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterKMSKeyARN, b.AttesterSeed = KeySourceKMS, testKMSKeyARN, testAttesterKMSKeyARN, make([]byte, 6145)
			return b
		},
		"attester key is the hpke key": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterKMSKeyARN, b.AttesterSeed = KeySourceKMS, testKMSKeyARN, testKMSKeyARN, []byte{4}
			return b
		},
		"attester key alias": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterKMSKeyARN, b.AttesterSeed = KeySourceKMS, testKMSKeyARN, "alias/attester", []byte{4}
			return b
		},
		"attester key in another region": func(b BuildInput) BuildInput {
			b.KeySource, b.KMSKeyARN, b.AttesterSeed = KeySourceKMS, testKMSKeyARN, []byte{4}
			b.AttesterKMSKeyARN = strings.Replace(testAttesterKMSKeyARN, "eu-central-1", "eu-west-1", 1)
			return b
		},
		"http indexer":          func(b BuildInput) BuildInput { b.IndexerURL = "http://photon.example.com"; return b },
		"query in indexer":      func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com?k=v"; return b },
		"fragment in indexer":   func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com#frag"; return b },
		"userinfo in indexer":   func(b BuildInput) BuildInput { b.IndexerURL = "https://user:pass@photon.example.com"; return b },
		"ip literal indexer":    func(b BuildInput) BuildInput { b.IndexerURL = "https://1.2.3.4/rpc"; return b },
		"uppercase indexer":     func(b BuildInput) BuildInput { b.IndexerURL = "https://Photon.Example.com"; return b },
		"single label indexer":  func(b BuildInput) BuildInput { b.IndexerURL = "https://localhost"; return b },
		"zero port indexer":     func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com:0"; return b },
		"leading zero port":     func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com:0443"; return b },
		"port over 65535":       func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com:70000"; return b },
		"duplicate host":        func(b BuildInput) BuildInput { b.IndexerURL = common.DefaultProvingKeysBaseURL + "/rpc"; return b },
		"multiline indexer url": func(b BuildInput) BuildInput { b.IndexerURL = "https://photon.example.com\n127.0.0.1 evil"; return b },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := BuildConfig(mutate(base)); err == nil {
				t.Fatalf("%s was unexpectedly accepted", name)
			}
		})
	}
}

func TestParseConfigRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	valid, err := MarshalConfig(Config{
		Backend:     BackendGnark,
		Concurrency: 2,
		KeySource:   KeySourceBoot,
		Routes:      []Route{{Host: "keys.example.com", Port: 443, VsockPort: 8001}},
	})
	if err != nil {
		t.Fatal(err)
	}
	withExtra := strings.Replace(string(valid), "{", `{"extra":true,`, 1)
	if _, err := ParseConfig([]byte(withExtra)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseConfig(append(valid, []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}

func TestMemoryPlanAndMeminfo(t *testing.T) {
	meminfo := []byte("MemTotal:       49152000 kB\nMemFree:        40000000 kB\n")
	totalMiB, err := ParseMemTotalMiB(meminfo)
	if err != nil {
		t.Fatal(err)
	}
	if totalMiB != 48000 {
		t.Fatalf("totalMiB = %d, want 48000", totalMiB)
	}

	// 48000 - 17408 - 2048 = 28544 MiB heap
	gnarkPlan, err := PlanMemory(totalMiB, BackendGnark)
	if err != nil {
		t.Fatal(err)
	}
	if gnarkPlan.GoHeapMiB != 28544 || gnarkPlan.AeglosLimitBytes != 0 {
		t.Fatalf("gnark plan %+v", gnarkPlan)
	}

	aeglosPlan, err := PlanMemory(totalMiB, BackendAeglosCPU)
	if err != nil {
		t.Fatal(err)
	}
	if aeglosPlan.GoHeapMiB != 14272 || aeglosPlan.AeglosLimitBytes != 14272*1024*1024 {
		t.Fatalf("aeglos plan %+v", aeglosPlan)
	}

	// Below minimum heap (17408 + 2048 + 8192 = 27648 MiB) must fail closed.
	if _, err := PlanMemory(KeysTmpfsMiB+MemoryReserveMiB+MinHeapMiB-1, BackendGnark); err == nil {
		t.Fatal("memory below minimum heap was accepted")
	}
	if _, err := ParseMemTotalMiB([]byte("MemFree: 100 kB\n")); err == nil {
		t.Fatal("missing MemTotal was accepted")
	}
}

func TestStartArgsAndEnv(t *testing.T) {
	cfg := Config{
		Backend:       BackendAeglosCPU,
		Concurrency:   6,
		KeySource:     KeySourceKMS,
		KMSKeyARN:     testKMSKeyARN,
		IndexerURL:    "https://photon.example.com",
		RequestTiming: true,
		Routes:        []Route{{Host: "keys.example.com", Port: 443, VsockPort: 8001}},
	}
	args := StartArgs(BinaryPath, cfg, []string{"zeta_key", "alpha_key"})
	wantArgs := []string{
		BinaryPath, "start",
		"--require-optimized-build",
		"--server-only",
		"--auto-download",
		"--preload-keys", "none",
		"--keys-dir", KeysDir,
		"--prover-address", "vsock:3001",
		"--metrics-address", "",
		"--tee", "nitro",
		"--transfer-concurrency", "6",
		"--serve", "transfer_*",
		"--serve", "merge_*",
		"--serve", "alpha_key",
		"--serve", "zeta_key",
		"--indexer-url", "https://photon.example.com",
	}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("args = %v\nwant   %v", args, wantArgs)
	}

	plan, err := PlanMemory(48000, BackendAeglosCPU)
	if err != nil {
		t.Fatal(err)
	}
	env := StartEnv([]string{"PATH=/bin", "GOMEMLIMIT=1MiB", "PROVER_BACKEND=gnark"}, cfg, plan)
	wantEnv := []string{
		"PATH=/bin",
		"GOMEMLIMIT=14272MiB",
		"PROVER_SYNC_CONCURRENCY=6",
		"PROVER_BACKEND=aeglos-cpu",
		"AEGLOS_MEMORY_LIMIT_BYTES=14965276672",
		"PROVER_REQUEST_TIMING=true",
	}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("env = %v\nwant  %v", env, wantEnv)
	}
}

func TestEgressDialerRoutesAllowedAndRefusesUnmeasured(t *testing.T) {
	routes := []Route{
		{Host: "d3gbdb0egjwcw9.cloudfront.net", Port: 443, VsockPort: 8001},
		{Host: "kms.eu-central-1.amazonaws.com", Port: 443, VsockPort: 8002},
	}
	var gotCID, gotPort uint32
	dial := NewEgressDialer(routes, func(_ context.Context, cid, port uint32) (net.Conn, error) {
		gotCID, gotPort = cid, port
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})

	conn, err := dial(context.Background(), "tcp", "KMS.EU-CENTRAL-1.AMAZONAWS.COM:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if gotCID != ParentCID || gotPort != 8002 {
		t.Fatalf("dialed (%d, %d), want (%d, 8002)", gotCID, gotPort, ParentCID)
	}

	for _, denied := range []string{
		"kms.eu-central-1.amazonaws.com:80",
		"kms.us-east-1.amazonaws.com:443",
		"169.254.169.254:80",
		"evil.example.com:443",
	} {
		if c, err := dial(context.Background(), "tcp", denied); err == nil {
			_ = c.Close()
			t.Fatalf("unmeasured egress %s was allowed", denied)
		}
	}
}

func TestDockerfileNitroInvariants(t *testing.T) {
	dockerfilePath := filepath.Join("..", "Dockerfile.nitro")
	raw, err := os.ReadFile(dockerfilePath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)

	for _, want := range []string{
		"FROM scratch",
		"light-prover nitro-config",
		"/etc/zolana-nitro/config.json",
		"/etc/ssl/certs/ca-certificates.crt",
		`CMD ["/usr/local/bin/light-prover", "nitro-init"]`,
		"FROM main AS gnark",
		"FROM main AS aeglos-cpu",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Dockerfile.nitro missing %q", want)
		}
	}
	for _, forbidden := range []string{"socat", "su-exec", "entrypoint.sh", "routes.sh", "nsswitch.conf", "libncursesw", "readline"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("Dockerfile.nitro still references %q", forbidden)
		}
	}
}
