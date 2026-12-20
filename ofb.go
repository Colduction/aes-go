package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
	"crypto/subtle"

	aesinternal "github.com/colduction/aes-go/internal/aes"
)

func cryptOFB(block cipher.Block, dst, src, iv []byte) {
	if len(src) < stdaes.BlockSize {
		cryptFeedbackTail(block, dst, src, iv)
		return
	}
	if !exactOverlap(dst, src) {
		n := len(src) &^ blockMask
		block.Encrypt(dst[:stdaes.BlockSize], iv)
		for i := stdaes.BlockSize; i < n; i += stdaes.BlockSize {
			block.Encrypt(dst[i:i+stdaes.BlockSize], dst[i-stdaes.BlockSize:i])
		}
		if len(src) != n {
			cryptFeedbackTail(block, dst, src, dst[n-stdaes.BlockSize:n])
		}
		subtle.XORBytes(dst, dst[:n], src[:n])
		return
	}
	stream := dst[:stdaes.BlockSize]
	first := [stdaes.BlockSize]byte(src)
	block.Encrypt(stream, iv)
	aesinternal.XORBlock(first[:], first[:], stream)
	dst = dst[stdaes.BlockSize:]
	for len(dst) >= stdaes.BlockSize {
		block.Encrypt(stream, stream)
		aesinternal.XORBlock(dst, dst, stream)
		dst = dst[stdaes.BlockSize:]
	}
	if len(dst) != 0 {
		block.Encrypt(stream, stream)
		subtle.XORBytes(dst, dst, stream[:len(dst)])
	}
	copy(stream, first[:])
}
