package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
)

func encryptECB(block cipher.Block, dst, src []byte) {
	for i := 0; i < len(src); i += stdaes.BlockSize {
		block.Encrypt(dst[i:i+stdaes.BlockSize], src[i:i+stdaes.BlockSize])
	}
}

func decryptECB(block cipher.Block, dst, src []byte) {
	for i := 0; i < len(src); i += stdaes.BlockSize {
		block.Decrypt(dst[i:i+stdaes.BlockSize], src[i:i+stdaes.BlockSize])
	}
}
