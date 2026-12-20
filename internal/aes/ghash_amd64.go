//go:build !purego

package aes

func cpuHasGHASH() bool {
	const pclmul = 1 << 1
	const ssse3 = 1 << 9
	return cpuFeatures()&(pclmul|ssse3) == pclmul|ssse3
}

func cpuFeatures() uint32
