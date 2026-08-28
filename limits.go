package main

import (
	"os"
	"strconv"
)

const (
	maxBytesEnv              = "FLEET_TRANSFER_MAX_BYTES"
	minFreeBytesEnv          = "FLEET_TRANSFER_MIN_FREE_BYTES"
	defaultMaxBytes    int64 = 10 << 30
	defaultMinFree     int64 = 1 << 30
	spaceCheckInterval int64 = 64 << 20
)

type diskSpaceFunc func(string) (uint64, error)

type transferLimits struct {
	maxBytes     int64
	minFreeBytes uint64
	diskSpace    diskSpaceFunc
}

func loadTransferLimits() (transferLimits, error) {
	maxBytes, err := configuredBytes(maxBytesEnv, defaultMaxBytes, false)
	if err != nil {
		return transferLimits{}, err
	}
	minFreeBytes, err := configuredBytes(minFreeBytesEnv, defaultMinFree, true)
	if err != nil {
		return transferLimits{}, err
	}
	return transferLimits{
		maxBytes:     maxBytes,
		minFreeBytes: uint64(minFreeBytes),
		diskSpace:    diskAvailableBytes,
	}, nil
}

func configuredBytes(name string, fallback int64, allowZero bool) (int64, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 0 || (!allowZero && parsed == 0) || parsed > maxSafeInteger {
		return 0, problem("invalid_configuration", "%s must be %sdecimal bytes no larger than %d", name, zeroPrefix(allowZero), maxSafeInteger)
	}
	return parsed, nil
}

func zeroPrefix(allowZero bool) string {
	if allowZero {
		return "non-negative "
	}
	return "positive "
}

func (limits transferLimits) checkSize(size int64) error {
	if size > limits.maxBytes {
		return problem("file_too_large", "file size %d exceeds configured limit %d", size, limits.maxBytes)
	}
	return nil
}

func (limits transferLimits) checkCapacity(directory string, remaining int64) error {
	if remaining < 0 {
		return problem("protocol_error", "remaining transfer size is invalid")
	}
	available, err := limits.diskSpace(directory)
	if err != nil {
		return problem("io_error", "check destination free space: %v", err)
	}
	if available < limits.minFreeBytes || available-limits.minFreeBytes < uint64(remaining) {
		return problem("insufficient_space", "destination lacks capacity for the remaining transfer and configured reserve")
	}
	return nil
}

func nextSpaceCheck(offset int64) int64 {
	if offset > maxSafeInteger-spaceCheckInterval {
		return maxSafeInteger
	}
	return offset + spaceCheckInterval
}
