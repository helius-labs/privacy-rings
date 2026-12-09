package nitro

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/helius-labs/zolana/prover/server/prover/common"
	"github.com/helius-labs/zolana/prover/server/tee"
)

const (
	ConfigPath           = "/etc/zolana-nitro/config.json"
	BinaryPath           = "/usr/local/bin/light-prover"
	KeysDir              = "/proving-keys"
	ReleaseKeysDir       = "/usr/share/zolana/release-keys"
	NSMDevicePath        = "/dev/nsm"
	ParentCID            = 3
	IngressVsockPort     = 3001
	FirstEgressVsockPort = 8001

	// KeysTmpfsMiB holds every served proving key plus one extra copy of the
	// largest served key for atomic .tmp download renames.
	KeysTmpfsMiB     = 17408
	MemoryReserveMiB = 2048
	MinHeapMiB       = 8192

	EnclaveUID = 65532
	EnclaveGID = 65532

	BackendGnark     = "gnark"
	BackendAeglosCPU = "aeglos-cpu"

	KeySourceBoot = "boot"
	KeySourceKMS  = "kms"

	// KMS caps a CiphertextBlob here.
	maxAttesterSeed = 6144
)

// Lowercase DNS name with at least two labels and an alphabetic TLD lead,
// rejecting bare IP literals, single-label names, and non-normalized hosts.
var dnsHostPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$`)

// Route maps one measured HTTPS origin to its parent vsock-proxy port.
type Route struct {
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	VsockPort uint32 `json:"vsock_port"`
}

// Config is the single measured Nitro enclave configuration at /etc/zolana-nitro/config.json.
type Config struct {
	Backend     string `json:"backend"`
	Concurrency int    `json:"concurrency"`
	KeySource   string `json:"key_source"`
	KMSKeyARN   string `json:"kms_key_arn,omitempty"`
	// AttesterSeed is the seed of the proof attester, encrypted under
	// AttesterKMSKeyARN. Both outlive this image: every image of a network
	// carries the same two, and the key's policy lists the images it serves.
	AttesterKMSKeyARN string  `json:"attester_kms_key_arn,omitempty"`
	AttesterSeed      []byte  `json:"attester_seed,omitempty"`
	IndexerURL        string  `json:"indexer_url,omitempty"`
	RequestTiming     bool    `json:"request_timing,omitempty"`
	Routes            []Route `json:"routes"`
}

// BuildInput holds the build-time parameters that materialize Config.
type BuildInput struct {
	Backend           string
	Concurrency       int
	KeySource         string
	KMSKeyARN         string
	AttesterKMSKeyARN string
	AttesterSeed      []byte
	IndexerURL        string
	RequestTiming     bool
	ProvingKeysURL    string
}

// MemoryPlan holds the enclave's derived Go and Aeglos heap budgets.
type MemoryPlan struct {
	TotalMiB         int64
	GoHeapMiB        int64
	AeglosLimitBytes int64
}

// BuildConfig validates build inputs and derives the measured egress routes.
func BuildConfig(in BuildInput) (Config, error) {
	provingKeysURL := in.ProvingKeysURL
	if provingKeysURL == "" {
		provingKeysURL = common.DefaultProvingKeysBaseURL
	}

	var urls []string
	urls = append(urls, provingKeysURL)
	if in.IndexerURL != "" {
		urls = append(urls, in.IndexerURL)
	}

	switch in.KeySource {
	case KeySourceBoot:
		if in.KMSKeyARN != "" {
			return Config{}, errors.New("key_source boot takes no kms_key_arn")
		}
	case KeySourceKMS:
		if in.KMSKeyARN == "" {
			return Config{}, errors.New("key_source kms requires kms_key_arn")
		}
		region, err := tee.ParseKMSKeyARN(in.KMSKeyARN)
		if err != nil {
			return Config{}, err
		}
		urls = append(urls, "https://kms."+region+".amazonaws.com")
	default:
		return Config{}, fmt.Errorf("key_source must be %q or %q, got %q", KeySourceKMS, KeySourceBoot, in.KeySource)
	}

	routes, err := buildRoutes(urls)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Backend:           in.Backend,
		Concurrency:       in.Concurrency,
		KeySource:         in.KeySource,
		KMSKeyARN:         in.KMSKeyARN,
		AttesterKMSKeyARN: in.AttesterKMSKeyARN,
		AttesterSeed:      in.AttesterSeed,
		IndexerURL:        in.IndexerURL,
		RequestTiming:     in.RequestTiming,
		Routes:            routes,
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks every invariant required of a measured enclave Config.
func (c Config) Validate() error {
	switch c.Backend {
	case BackendGnark, BackendAeglosCPU:
	default:
		return fmt.Errorf("backend must be %q or %q, got %q", BackendGnark, BackendAeglosCPU, c.Backend)
	}
	if c.Concurrency < 1 || c.Concurrency > 99 {
		return fmt.Errorf("concurrency must be 1 to 99, got %d", c.Concurrency)
	}
	switch c.KeySource {
	case KeySourceBoot:
		if c.KMSKeyARN != "" {
			return errors.New("key_source boot takes no kms_key_arn")
		}
	case KeySourceKMS:
		if _, err := tee.ParseKMSKeyARN(c.KMSKeyARN); err != nil {
			return err
		}
	default:
		return fmt.Errorf("key_source must be %q or %q, got %q", KeySourceKMS, KeySourceBoot, c.KeySource)
	}
	if c.AttesterKMSKeyARN != "" || len(c.AttesterSeed) != 0 {
		if err := c.validateAttester(); err != nil {
			return err
		}
	}
	if c.IndexerURL != "" {
		if _, _, err := parseHTTPSOrigin(c.IndexerURL); err != nil {
			return fmt.Errorf("indexer_url: %w", err)
		}
	}
	if len(c.Routes) == 0 {
		return errors.New("routes must not be empty")
	}
	seenHosts := make(map[string]struct{}, len(c.Routes))
	seenPorts := make(map[uint32]struct{}, len(c.Routes))
	for _, r := range c.Routes {
		if !dnsHostPattern.MatchString(r.Host) {
			return fmt.Errorf("route host %q is not a lowercase DNS name", r.Host)
		}
		if r.Port == 0 {
			return fmt.Errorf("route %s has port 0", r.Host)
		}
		if r.VsockPort < FirstEgressVsockPort {
			return fmt.Errorf("route %s vsock_port %d is below %d", r.Host, r.VsockPort, FirstEgressVsockPort)
		}
		if _, dup := seenHosts[r.Host]; dup {
			return fmt.Errorf("duplicate egress route host %q", r.Host)
		}
		seenHosts[r.Host] = struct{}{}
		if _, dup := seenPorts[r.VsockPort]; dup {
			return fmt.Errorf("duplicate egress vsock_port %d", r.VsockPort)
		}
		seenPorts[r.VsockPort] = struct{}{}
	}
	return nil
}

func (c Config) validateAttester() error {
	switch {
	case c.AttesterKMSKeyARN == "" || len(c.AttesterSeed) == 0:
		return errors.New("attester_kms_key_arn and attester_seed come together")
	case len(c.AttesterSeed) > maxAttesterSeed:
		return fmt.Errorf("attester_seed has %d bytes", len(c.AttesterSeed))
	case c.KeySource != KeySourceKMS:
		return errors.New("attester_kms_key_arn requires key_source kms")
	case c.AttesterKMSKeyARN == c.KMSKeyARN:
		// One key under one policy would hand the attester seed to every
		// image that key admits, and that key does not outlive its image.
		return errors.New("attester_kms_key_arn must not be kms_key_arn")
	}
	region, err := tee.ParseKMSKeyARN(c.AttesterKMSKeyARN)
	if err != nil {
		return fmt.Errorf("attester_kms_key_arn: %w", err)
	}
	// The image routes one KMS endpoint.
	if own, _ := tee.ParseKMSKeyARN(c.KMSKeyARN); region != own {
		return fmt.Errorf("attester_kms_key_arn is in %s, kms_key_arn in %s", region, own)
	}
	return nil
}

// MarshalConfig encodes Config as canonical indented JSON with a trailing newline.
func MarshalConfig(cfg Config) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// WriteConfig validates and writes Config to path.
func WriteConfig(path string, cfg Config) error {
	data, err := MarshalConfig(cfg)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

// ReadConfig reads and strictly validates a Nitro enclave Config JSON file.
func ReadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read nitro config: %w", err)
	}
	return ParseConfig(raw)
}

// ParseConfig strictly decodes and validates a Nitro enclave Config JSON payload.
func ParseConfig(raw []byte) (Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse nitro config: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("parse nitro config: trailing data after JSON object")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid nitro config: %w", err)
	}
	return cfg, nil
}

func buildRoutes(urls []string) ([]Route, error) {
	routes := make([]Route, 0, len(urls))
	seen := make(map[string]struct{}, len(urls))
	for i, raw := range urls {
		host, port, err := parseHTTPSOrigin(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[host]; dup {
			return nil, fmt.Errorf("duplicate egress route host %q", host)
		}
		seen[host] = struct{}{}
		routes = append(routes, Route{
			Host:      host,
			Port:      port,
			VsockPort: FirstEgressVsockPort + uint32(i),
		})
	}
	return routes, nil
}

func parseHTTPSOrigin(raw string) (string, uint16, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", 0, fmt.Errorf("egress URL %q must be single-line", raw)
	}
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return "", 0, fmt.Errorf("egress URL %q must use https", raw)
	}
	if strings.ContainsAny(rest, "?#@") {
		return "", 0, fmt.Errorf("egress URL %q must not carry credentials, query or fragment", raw)
	}
	authority, _, _ := strings.Cut(rest, "/")
	if authority == "" {
		return "", 0, fmt.Errorf("egress URL %q has an empty host", raw)
	}

	host := authority
	port := uint16(443)
	if h, p, hasColon := strings.Cut(authority, ":"); hasColon {
		if strings.Contains(p, ":") || p == "" || strings.HasPrefix(p, "0") {
			return "", 0, fmt.Errorf("egress URL %q has an invalid port", raw)
		}
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed < 1 || parsed > 65535 {
			return "", 0, fmt.Errorf("egress URL %q has an invalid port", raw)
		}
		host = h
		port = uint16(parsed)
	}
	if !dnsHostPattern.MatchString(host) {
		return "", 0, fmt.Errorf("egress host %q must be a lowercase DNS name", host)
	}
	return host, port, nil
}

// ParseMemTotalMiB parses MemTotal from /proc/meminfo contents into MiB.
func ParseMemTotalMiB(meminfo []byte) (int64, error) {
	for line := range strings.SplitSeq(string(meminfo), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kb <= 0 {
				return 0, fmt.Errorf("invalid MemTotal value %q", fields[1])
			}
			return kb / 1024, nil
		}
	}
	return 0, errors.New("MemTotal not found in /proc/meminfo")
}

// PlanMemory computes the Go and Aeglos memory ceilings for an enclave with totalMiB RAM.
func PlanMemory(totalMiB int64, backend string) (MemoryPlan, error) {
	heapMiB := totalMiB - KeysTmpfsMiB - MemoryReserveMiB
	if heapMiB < MinHeapMiB {
		return MemoryPlan{}, fmt.Errorf(
			"enclave memory %d MiB leaves %d MiB after %d MiB key tmpfs and %d MiB reserve (need at least %d MiB)",
			totalMiB, heapMiB, KeysTmpfsMiB, MemoryReserveMiB, MinHeapMiB,
		)
	}
	plan := MemoryPlan{TotalMiB: totalMiB}
	switch backend {
	case BackendGnark:
		plan.GoHeapMiB = heapMiB
	case BackendAeglosCPU:
		aeglosMiB := heapMiB / 2
		plan.GoHeapMiB = heapMiB - aeglosMiB
		plan.AeglosLimitBytes = aeglosMiB * 1024 * 1024
	default:
		return MemoryPlan{}, fmt.Errorf("unknown backend %q", backend)
	}
	return plan, nil
}

// StartArgs returns the argv passed to light-prover start inside the enclave.
func StartArgs(binaryPath string, cfg Config, bakedKeyNames []string) []string {
	args := []string{
		binaryPath,
		"start",
		"--require-optimized-build",
		"--server-only",
		"--auto-download",
		"--preload-keys", "none",
		"--keys-dir", KeysDir,
		"--prover-address", fmt.Sprintf("vsock:%d", IngressVsockPort),
		"--metrics-address", "",
		"--tee", "nitro",
		"--transfer-concurrency", strconv.Itoa(cfg.Concurrency),
		"--serve", "transfer_*",
		"--serve", "merge_*",
	}
	sorted := slices.Clone(bakedKeyNames)
	slices.Sort(sorted)
	for _, name := range sorted {
		args = append(args, "--serve", name)
	}
	if cfg.IndexerURL != "" {
		args = append(args, "--indexer-url", cfg.IndexerURL)
	}
	return args
}

// StartEnv returns the environment passed to light-prover start inside the enclave.
func StartEnv(baseEnv []string, cfg Config, plan MemoryPlan) []string {
	managed := map[string]struct{}{
		"GOMEMLIMIT":                {},
		"PROVER_BACKEND":            {},
		"PROVER_SYNC_CONCURRENCY":   {},
		"PROVER_REQUEST_TIMING":     {},
		"AEGLOS_MEMORY_LIMIT_BYTES": {},
	}
	out := make([]string, 0, len(baseEnv)+5)
	for _, entry := range baseEnv {
		k, _, _ := strings.Cut(entry, "=")
		if _, drop := managed[k]; !drop {
			out = append(out, entry)
		}
	}
	out = append(out,
		fmt.Sprintf("GOMEMLIMIT=%dMiB", plan.GoHeapMiB),
		fmt.Sprintf("PROVER_SYNC_CONCURRENCY=%d", cfg.Concurrency),
	)
	if cfg.Backend == BackendAeglosCPU {
		out = append(out,
			"PROVER_BACKEND="+BackendAeglosCPU,
			fmt.Sprintf("AEGLOS_MEMORY_LIMIT_BYTES=%d", plan.AeglosLimitBytes),
		)
	}
	if cfg.RequestTiming {
		out = append(out, "PROVER_REQUEST_TIMING=true")
	}
	return out
}
