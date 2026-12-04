//go:build !linux

package nitro

import "errors"

// RunInit is only supported inside a Linux AWS Nitro Enclave.
func RunInit(_, _ string) error {
	return errors.New("nitro-init is only supported on Linux Nitro Enclaves")
}
