package aes

import "crypto/cipher"

// AEADCipher is an authenticated encryption cipher.
//
// Use [cipher.AEAD.Seal] and [cipher.AEAD.Open] with per-message nonces
// and associated data for reusable nonce-based ciphers.
type AEADCipher interface {
	cipher.AEAD

	// Encrypt encrypts with the constructor's fixed parameters. With GCM
	// or GCM-SIV, supply a nonce at construction and encrypt only once.
	Encrypt(plaintext []byte) ([]byte, error)

	// Decrypt authenticates and decrypts using the constructor's fixed parameters.
	Decrypt(ciphertext []byte) ([]byte, error)
}
