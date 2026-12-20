package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
	"crypto/subtle"

	aesinternal "github.com/colduction/aes-go/internal/aes"
)

func encryptCBC(block cipher.Block, dst, src, iv []byte) {
	for len(src) > 0 {
		subtle.XORBytes(dst[:stdaes.BlockSize], src[:stdaes.BlockSize], iv)
		block.Encrypt(dst[:stdaes.BlockSize], dst[:stdaes.BlockSize])
		iv = dst[:stdaes.BlockSize]
		dst, src = dst[stdaes.BlockSize:], src[stdaes.BlockSize:]
	}
}

func decryptCBC(c *Cipher, dst, src, iv []byte) {
	if c.pool != nil {
		mode, _ := c.pool.Get().(resettableBlockMode)
		if mode == nil {
			raw := cipher.NewCBCDecrypter(c.block, iv)
			var ok bool
			if mode, ok = raw.(resettableBlockMode); !ok {
				raw.CryptBlocks(dst, src)
				return
			}
		} else {
			mode.SetIV(iv)
		}
		mode.CryptBlocks(dst, src)
		c.pool.Put(mode)
		return
	}
	if !exactOverlap(dst, src) {
		decryptECB(c.block, dst, src)
		aesinternal.XORBlock(dst, dst, iv)
		subtle.XORBytes(dst[stdaes.BlockSize:], dst[stdaes.BlockSize:], src[:len(src)-stdaes.BlockSize])
		return
	}
	for end := len(src); end > 0; end -= stdaes.BlockSize {
		start := end - stdaes.BlockSize
		feedback := iv
		if start > 0 {
			feedback = src[start-stdaes.BlockSize : start]
		}
		out := dst[start:end]
		c.block.Decrypt(out, src[start:end])
		aesinternal.XORBlock(out, out, feedback)
	}
}

type resettableBlockMode interface {
	cipher.BlockMode
	SetIV([]byte)
}
