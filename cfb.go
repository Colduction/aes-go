package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
	"crypto/subtle"

	aesinternal "github.com/colduction/aes-go/internal/aes"
)

func encryptCFB(block cipher.Block, dst, src, iv []byte) {
	n := len(src) &^ blockMask
	for i := 0; i < n; i += stdaes.BlockSize {
		saved := [stdaes.BlockSize]byte(src[i:])
		out := dst[i : i+stdaes.BlockSize]
		block.Encrypt(out, iv)
		subtle.XORBytes(out, out, saved[:])
		iv = out
	}
	if n != len(src) {
		cryptFeedbackTail(block, dst, src, iv)
	}
}

func decryptCFB(block cipher.Block, dst, src, iv []byte) {
	end := len(src)
	if tail := end & blockMask; tail != 0 {
		start := end - tail
		feedback := iv
		if start > 0 {
			feedback = src[start-stdaes.BlockSize : start]
		}
		cryptFeedbackTail(block, dst, src, feedback)
		end = start
	}

	for end > 0 {
		start := end - stdaes.BlockSize
		feedback := iv
		if start > 0 {
			feedback = src[start-stdaes.BlockSize : start]
		}
		saved := [stdaes.BlockSize]byte(src[start:end])
		out := dst[start:end]
		block.Encrypt(out, feedback)
		aesinternal.XORBlock(out, out, saved[:])
		end = start
	}
}

func cryptFeedbackTail(block cipher.Block, dst, src, iv []byte) {
	n := len(src) &^ blockMask
	if n == 0 {
		var stream [stdaes.BlockSize]byte
		block.Encrypt(stream[:], iv)
		subtle.XORBytes(dst, src, stream[:len(src)])
		return
	}
	stream := dst[n-stdaes.BlockSize : n]
	saved := [stdaes.BlockSize]byte(stream)
	block.Encrypt(stream, iv)
	subtle.XORBytes(dst[n:], src[n:], stream[:len(src)-n])
	copy(stream, saved[:])
}
