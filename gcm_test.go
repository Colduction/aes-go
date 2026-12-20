package aes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func TestGCMOwnership(t *testing.T) {
	for _, size := range []int{8, 12, 16} {
		key := make([]byte, KeySize256)
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := bytes.Repeat([]byte{0x23}, size)
		aad := []byte("metadata")
		plaintext := []byte("message")
		ref, err := cipher.NewGCMWithNonceSize(block, size)
		if err != nil {
			t.Fatal(err)
		}
		want := ref.Seal(nil, nonce, plaintext, aad)
		c, err := NewGCM(key, nonce, aad)
		if err != nil {
			t.Fatal(err)
		}
		clear(key)
		clear(nonce)
		clear(aad)
		got, err := c.Encrypt(plaintext)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("nonce size %d: %x, %v", size, got, err)
		}
		out, err := c.Decrypt(got)
		if err != nil || !bytes.Equal(out, plaintext) {
			t.Fatal(err)
		}
	}
}

func BenchmarkNewGCM(b *testing.B) {
	key := make([]byte, KeySize256)
	nonce := make([]byte, 12)
	aad := make([]byte, 32)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := NewGCM(key, nonce, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func TestGCMBoundaries(t *testing.T) {
	key := make([]byte, KeySize128)
	nonce := make([]byte, 12)
	for _, size := range []int{-1, 0, 1, 11, 12, 13, 14, 15, 16, 17} {
		c, err := NewGCMWithTagSize(key, nonce, nil, size)
		if size != 0 && (size < 12 || size > 16) {
			if err != GCMTagSizeError(size) || c != nil {
				t.Fatalf("tag %d: %v", size, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if size == 0 {
			size = 16
		}
		if c.Overhead() != size || c.NonceSize() != 12 {
			t.Fatalf("tag %d, nonce %d", c.Overhead(), c.NonceSize())
		}
		if out, encErr := c.Encrypt(nil); encErr != InvalidDataError(0) || out != nil {
			t.Fatal(encErr)
		}
		if out, decErr := c.Decrypt(nil); decErr != InvalidCiphertextError(0) || out != nil {
			t.Fatal(decErr)
		}
	}
	for _, n := range []int{0, 1, 11, 13, 16} {
		if _, err := NewGCMWithTagSize(key, make([]byte, n), nil, 16); err != GCMNonceSizeError(n) {
			t.Fatalf("nonce length %d: %v", n, err)
		}
	}
	if _, err := NewGCM(key[:15], nonce, nil); err != KeySizeError(15) {
		t.Fatal(err)
	}
}
