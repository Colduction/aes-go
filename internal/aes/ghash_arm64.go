//go:build !purego && !windows

package aes

import (
	"encoding/binary"
	"os"
	"runtime"
)

func cpuHasGHASH() bool {
	switch runtime.GOOS {
	case "darwin":
		return true
	case "linux", "android":
		const atHwcap = 16
		const hwcapPMULL = 1 << 4
		auxv, err := os.ReadFile("/proc/self/auxv")
		if err != nil {
			return false
		}
		for len(auxv) >= 16 {
			switch binary.LittleEndian.Uint64(auxv) {
			case 0:
				return false
			case atHwcap:
				return binary.LittleEndian.Uint64(auxv[8:])&hwcapPMULL != 0
			}
			auxv = auxv[16:]
		}
	}
	return false
}
