//go:build !purego

package aes

import "syscall"

func cpuHasGHASH() bool {
	const armV8CryptoInstructionsAvailable = 30
	feature := syscall.NewLazyDLL("kernel32.dll").NewProc("IsProcessorFeaturePresent")
	if err := feature.Find(); err != nil {
		return false
	}
	present, _, _ := feature.Call(armV8CryptoInstructionsAvailable)
	return present != 0
}
