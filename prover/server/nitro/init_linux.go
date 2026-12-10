//go:build linux

package nitro

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// RunInit prepares the Nitro Enclave filesystem and memory ceilings from
// cfgPath, drops privileges to the unprivileged enclave user, and execs
// light-prover start in place.
func RunInit(cfgPath, binaryPath string) error {
	cfg, err := ReadConfig(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(KeysDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", KeysDir, err)
	}
	opts := fmt.Sprintf("size=%dm,mode=0700,uid=%d,gid=%d", KeysTmpfsMiB, EnclaveUID, EnclaveGID)
	if err := syscall.Mount("proving-keys", KeysDir, "tmpfs", 0, opts); err != nil {
		return fmt.Errorf("mount tmpfs on %s: %w", KeysDir, err)
	}

	bakedKeys, err := moveReleaseKeys(ReleaseKeysDir, KeysDir)
	if err != nil {
		return err
	}

	if err := os.Chown(NSMDevicePath, EnclaveUID, EnclaveGID); err != nil {
		return fmt.Errorf("chown %s: %w", NSMDevicePath, err)
	}

	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return fmt.Errorf("read /proc/meminfo: %w", err)
	}
	totalMiB, err := ParseMemTotalMiB(meminfo)
	if err != nil {
		return err
	}
	plan, err := PlanMemory(totalMiB, cfg.Backend)
	if err != nil {
		return err
	}

	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := syscall.Setgid(EnclaveGID); err != nil {
		return fmt.Errorf("setgid %d: %w", EnclaveGID, err)
	}
	if err := syscall.Setuid(EnclaveUID); err != nil {
		return fmt.Errorf("setuid %d: %w", EnclaveUID, err)
	}

	argv := StartArgs(binaryPath, cfgPath, cfg, bakedKeys)
	env := StartEnv(os.Environ(), cfg, plan)
	return syscall.Exec(binaryPath, argv, env)
}

func moveReleaseKeys(srcDir, dstDir string) ([]string, error) {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", srcDir, err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".key") {
			continue
		}
		src := filepath.Join(srcDir, entry.Name())
		dst := filepath.Join(dstDir, entry.Name())
		if err := moveKeyFile(src, dst); err != nil {
			return nil, err
		}
		names = append(names, strings.TrimSuffix(entry.Name(), ".key"))
	}
	return names, nil
}

func moveKeyFile(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		if !errors.Is(err, syscall.EXDEV) {
			return fmt.Errorf("move %s to %s: %w", src, dst, err)
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}
		if err := os.Remove(src); err != nil {
			return fmt.Errorf("remove %s after copy: %w", src, err)
		}
	}
	if err := os.Chown(dst, EnclaveUID, EnclaveGID); err != nil {
		return fmt.Errorf("chown %s: %w", dst, err)
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	return nil
}
