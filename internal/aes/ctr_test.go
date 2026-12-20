package aes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"strconv"
	"testing"
)

func TestCryptCTR(t *testing.T) {
	for _, keyLen := range []int{16, 24, 32} {
		block, err := aes.NewCipher(seqBytes(keyLen))
		if err != nil {
			t.Fatal(err)
		}
		for _, iv := range [][]byte{seqBytes(aes.BlockSize), bytes.Repeat([]byte{0xff}, aes.BlockSize), append(seqBytes(8), bytes.Repeat([]byte{0xff}, 8)...)} {
			original := bytes.Clone(iv)
			for n := range 130 {
				msg := seqBytes(n)
				want := make([]byte, n)
				cipher.NewCTR(block, iv).XORKeyStream(want, msg)
				buf := make([]byte, n+2)
				dst := buf[1 : n+1]
				CryptCTR(block, dst, msg, iv)
				if !bytes.Equal(dst, want) {
					t.Fatalf("key size %d, message length %d, IV %x: ciphertext mismatch", keyLen, n, iv)
				}
				CryptCTR(block, dst, dst, iv)
				if !bytes.Equal(dst, msg) || !bytes.Equal(iv, original) || buf[0] != 0 || buf[n+1] != 0 {
					t.Fatalf("key size %d, message length %d, IV %x: in-place or boundary mismatch", keyLen, n, iv)
				}
			}
		}
	}
}

func BenchmarkCryptCTR(b *testing.B) {
	block, err := aes.NewCipher(seqBytes(16))
	if err != nil {
		b.Fatal(err)
	}
	iv := seqBytes(aes.BlockSize)
	for _, n := range []int{1, 16, 17, 32, 47, 64, 65, 80, 96, 128, 256, 1024} {
		src := seqBytes(n)
		dst := make([]byte, n)
		b.Run("AES/"+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(n))
			for b.Loop() {
				CryptCTR(block, dst, src, iv)
			}
		})
		b.Run("Standard/"+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(n))
			for b.Loop() {
				cipher.NewCTR(block, iv).XORKeyStream(dst, src)
			}
		})
	}
}
