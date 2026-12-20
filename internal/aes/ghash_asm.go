//go:build (amd64 || arm64) && !purego

package aes

import (
	"os"
	"strings"
)

var useGHASHAsm = enableGHASH()

func enableGHASH() bool {
	for opt := range strings.SplitSeq(os.Getenv("GODEBUG"), ",") {
		switch opt {
		case "cpu.all=off", "cpu.pclmulqdq=off", "cpu.ssse3=off", "cpu.pmull=off":
			return false
		}
	}
	return cpuHasGHASH()
}

func ghashBlocks(pt *ghashProductTable, y *ghashFieldElem, blocks []byte, polyval bool) {
	if !useGHASHAsm {
		ghashBlocksGeneric(pt, y, blocks, polyval)
		return
	}
	ghashBlocksAsm(&pt[0], y, blocks, polyval)
}

//go:noescape
func ghashBlocksAsm(h, y *ghashFieldElem, blocks []byte, polyval bool)
