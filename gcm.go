package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
	"fmt"
)

const (
	gcmStdNonceSize = 12
	gcmMinTagSize   = 12
	gcmMaxTagSize   = stdaes.BlockSize
)

// GCMNonceSizeError is returned when an AES-GCM nonce has the wrong length.
type GCMNonceSizeError int

// Error describes the invalid nonce size.
func (e GCMNonceSizeError) Error() string {
	return fmt.Sprintf("aes-gcm: invalid nonce size %d: nonce must be > 0 bytes", int(e))
}

// GCMTagSizeError is returned when an AES-GCM tag has the wrong length.
type GCMTagSizeError int

// Error describes the invalid tag size.
func (e GCMTagSizeError) Error() string {
	return fmt.Sprintf("aes-gcm: invalid tag size %d: must be between %d and %d bytes", int(e), gcmMinTagSize, gcmMaxTagSize)
}

// GCMDataSizeError is returned when AES-GCM plaintext is too large.
type GCMDataSizeError int

// Error describes the invalid plaintext size.
func (e GCMDataSizeError) Error() string {
	return fmt.Sprintf("aes-gcm: plaintext too large (%d bytes)", int(e))
}

type gcmCipher struct {
	cipher.AEAD
	nonce          []byte
	additionalData []byte
}

var _ AEADCipher = (*gcmCipher)(nil)

// NewGCM returns a new AES-GCM cipher with the standard 16-byte tag.
//
// The key must be 16, 24, or 32 bytes. The nonce must not be reused with the
// same key. A 12-byte nonce is recommended. The constructor copies the
// nonce and additional data for [AEADCipher.Encrypt] and [AEADCipher.Decrypt].
// For multiple messages, use [cipher.AEAD.Seal] with a fresh nonce each time.
func NewGCM(key, nonce, additionalData []byte) (AEADCipher, error) {
	return newGCMCipher(key, nonce, additionalData, 0)
}

// NewGCMWithTagSize returns a new AES-GCM cipher with a custom tag size.
//
// Explicit tag sizes must be between 12 and 16 bytes and require a
// 12-byte nonce. A zero tag size selects the defaults of [NewGCM].
func NewGCMWithTagSize(key, nonce, additionalData []byte, tagSize int) (AEADCipher, error) {
	return newGCMCipher(key, nonce, additionalData, tagSize)
}

func newGCMCipher(key, nonce, additionalData []byte, tagSize int) (AEADCipher, error) {
	if len(nonce) == 0 {
		return nil, GCMNonceSizeError(0)
	}
	block, err := stdaes.NewCipher(key)
	if err != nil {
		return nil, KeySizeError(len(key))
	}

	var aead cipher.AEAD
	switch {
	case tagSize != 0:
		if tagSize < gcmMinTagSize || tagSize > gcmMaxTagSize {
			return nil, GCMTagSizeError(tagSize)
		}
		if len(nonce) != gcmStdNonceSize {
			return nil, GCMNonceSizeError(len(nonce))
		}
		aead, err = cipher.NewGCMWithTagSize(block, tagSize)
	case len(nonce) != gcmStdNonceSize:
		aead, err = cipher.NewGCMWithNonceSize(block, len(nonce))
	default:
		aead, err = cipher.NewGCM(block)
	}
	if err != nil {
		return nil, err
	}

	params := make([]byte, len(nonce)+len(additionalData))
	copy(params, nonce)
	copy(params[len(nonce):], additionalData)
	return &gcmCipher{AEAD: aead, nonce: params[:len(nonce):len(nonce)], additionalData: params[len(nonce):]}, nil
}

// Encrypt encrypts plaintext and appends the authentication tag to the ciphertext.
func (c *gcmCipher) Encrypt(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, InvalidDataError(0)
	}
	if uint64(len(plaintext)) > (1<<32-2)*uint64(stdaes.BlockSize) {
		return nil, GCMDataSizeError(len(plaintext))
	}
	return c.Seal(nil, c.nonce, plaintext, c.additionalData), nil
}

// Decrypt authenticates and decrypts ciphertext.
func (c *gcmCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, InvalidCiphertextError(0)
	}
	return c.Open(nil, c.nonce, ciphertext, c.additionalData)
}
