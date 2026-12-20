package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
)

const (
	// IVSize is the size in bytes of two concatenated AES blocks.
	IVSize    = aes.BlockSize << 1
	blockMask = aes.BlockSize - 1
)

type igeEncrypter struct {
	b      cipher.Block
	prevCT [aes.BlockSize]byte
	prevPT [aes.BlockSize]byte
}

type igeDecrypter struct {
	b      cipher.Block
	prevCT [aes.BlockSize]byte
	prevPT [aes.BlockSize]byte
}

// NewIGEEncrypter returns an IGE [cipher.BlockMode] for an AES block cipher.
// It copies the initial ciphertext and plaintext feedback blocks, in that
// order, and panics if the IV is shorter than [IVSize] bytes.
// The mode carries both feedback blocks across calls.
func NewIGEEncrypter(block cipher.Block, iv []byte) cipher.BlockMode {
	var enc igeEncrypter
	enc.b = block
	copy(enc.prevCT[:], iv[:aes.BlockSize])
	copy(enc.prevPT[:], iv[aes.BlockSize:IVSize])
	return &enc
}

// NewIGEDecrypter returns an IGE [cipher.BlockMode] for AES decryption.
// It uses the same IV layout, length checks and feedback rules as [NewIGEEncrypter].
func NewIGEDecrypter(block cipher.Block, iv []byte) cipher.BlockMode {
	var dec igeDecrypter
	dec.b = block
	copy(dec.prevCT[:], iv[:aes.BlockSize])
	copy(dec.prevPT[:], iv[aes.BlockSize:IVSize])
	return &dec
}

// BlockSize returns the cipher block size.
func (*igeEncrypter) BlockSize() int { return aes.BlockSize }

// CryptBlocks encrypts full blocks of src into dst using the IGE recurrence.
func (x *igeEncrypter) CryptBlocks(dst, src []byte) {
	if len(src)&blockMask != 0 {
		panic("ige: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("ige: output smaller than input")
	}

	feedback := x.prevCT[:]
	for i := 0; i < len(src); i += aes.BlockSize {
		s := src[i : i+aes.BlockSize : i+aes.BlockSize]
		d := dst[i : i+aes.BlockSize : i+aes.BlockSize]
		saved := [aes.BlockSize]byte(s)
		subtle.XORBytes(d, s, feedback)
		x.b.Encrypt(d, d)
		subtle.XORBytes(d, d, x.prevPT[:])
		x.prevPT = saved
		feedback = d
	}
	copy(x.prevCT[:], feedback)
}

// BlockSize returns the cipher block size.
func (*igeDecrypter) BlockSize() int { return aes.BlockSize }

// CryptBlocks decrypts full blocks of src into dst using the IGE recurrence.
func (x *igeDecrypter) CryptBlocks(dst, src []byte) {
	if len(src)&blockMask != 0 {
		panic("ige: input not full blocks")
	}
	if len(dst) < len(src) {
		panic("ige: output smaller than input")
	}

	feedback := x.prevPT[:]
	for i := 0; i < len(src); i += aes.BlockSize {
		s := src[i : i+aes.BlockSize : i+aes.BlockSize]
		d := dst[i : i+aes.BlockSize : i+aes.BlockSize]
		saved := [aes.BlockSize]byte(s)
		subtle.XORBytes(d, s, feedback)
		x.b.Decrypt(d, d)
		subtle.XORBytes(d, d, x.prevCT[:])
		x.prevCT = saved
		feedback = d
	}
	copy(x.prevPT[:], feedback)
}
