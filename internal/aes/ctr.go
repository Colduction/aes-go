package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

// ShortCTRLimit is the largest message size in bytes for the short CTR path.
const ShortCTRLimit = 4 * aes.BlockSize

func shortCTR(n int) bool {
	return n <= ShortCTRLimit && !fips140.Enabled()
}

// XORBlock writes the XOR of the first AES block of x and y into dst.
// The slices must contain at least one block and may overlap exactly.
func XORBlock(dst, x, y []byte) {
	lo := binary.LittleEndian.Uint64(x) ^ binary.LittleEndian.Uint64(y)
	hi := binary.LittleEndian.Uint64(x[8:]) ^ binary.LittleEndian.Uint64(y[8:])
	binary.LittleEndian.PutUint64(dst, lo)
	binary.LittleEndian.PutUint64(dst[8:], hi)
}

// CryptCTR encrypts or decrypts src into dst using AES-CTR with a 16-byte IV.
// It increments the entire counter in big-endian order as in NIST SP 800-38A,
// Appendix B. The caller must provide enough output space, check for inexact
// overlap and ensure that the output does not overlap the IV.
// The counter ranges for distinct messages under the same key must be disjoint.
func CryptCTR(block cipher.Block, dst, src, iv []byte) {
	if !shortCTR(len(src)) {
		cipher.NewCTR(block, iv).XORKeyStream(dst, src)
		return
	}
	if len(src) >= aes.BlockSize {
		first := [aes.BlockSize]byte(src)
		for i := aes.BlockSize; i < len(src); i += aes.BlockSize {
			lo, carry := bits.Add64(binary.BigEndian.Uint64(iv[8:]), uint64(i/aes.BlockSize), 0)
			hi, _ := bits.Add64(binary.BigEndian.Uint64(iv), 0, carry)
			binary.BigEndian.PutUint64(dst, hi)
			binary.BigEndian.PutUint64(dst[8:], lo)
			block.Encrypt(dst, dst)
			subtle.XORBytes(dst[i:], src[i:], dst[:aes.BlockSize])
		}
		block.Encrypt(dst, iv)
		XORBlock(dst, first[:], dst)
		return
	}
	var buf [aes.BlockSize]byte
	block.Encrypt(buf[:], iv)
	subtle.XORBytes(dst, src, buf[:])
	clear(buf[:])
}
