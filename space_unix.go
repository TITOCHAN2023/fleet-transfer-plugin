//go:build darwin || linux

package main

import (
	"fmt"
	"syscall"
)

func diskAvailableBytes(path string) (uint64, error) {
	var status syscall.Statfs_t
	if err := syscall.Statfs(path, &status); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", path, err)
	}
	blocks := uint64(status.Bavail)
	blockSize := uint64(status.Bsize)
	maxUint64 := ^uint64(0)
	if blockSize != 0 && blocks > maxUint64/blockSize {
		return maxUint64, nil
	}
	return blocks * blockSize, nil
}
