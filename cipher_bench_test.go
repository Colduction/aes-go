package aes

import (
	"bytes"
	"strconv"
	"testing"

	"github.com/colduction/aes-go/padding"
)

var benchmarkOutput []byte

func BenchmarkCipherReuse(b *testing.B) {
	key := make([]byte, KeySize128)
	plaintext := make([]byte, 1024)

	for _, tc := range []struct {
		name string
		iv   []byte
		mode Mode
	}{
		{name: "CBC", mode: ModeCBC, iv: make([]byte, 16)},
		{name: "CFB", mode: ModeCFB, iv: make([]byte, 16)},
		{name: "CTR", mode: ModeCTR, iv: make([]byte, 16)},
		{name: "ECB", mode: ModeECB},
		{name: "IGE", mode: ModeIGE, iv: make([]byte, IGEIVSize)},
		{name: "OFB", mode: ModeOFB, iv: make([]byte, 16)},
	} {
		c, err := New(tc.mode, key, tc.iv, nil)
		if err != nil {
			b.Fatal(err)
		}
		ciphertext, err := c.Encrypt(plaintext)
		if err != nil {
			b.Fatal(err)
		}
		encryptDst := make([]byte, 0, len(ciphertext))
		decryptDst := make([]byte, 0, len(plaintext))

		b.Run(tc.name+"/Encrypt/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				benchmarkOutput, _ = c.Encrypt(plaintext)
			}
		})
		b.Run(tc.name+"/Decrypt/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(ciphertext)))
			for b.Loop() {
				benchmarkOutput, _ = c.Decrypt(ciphertext)
			}
		})
		b.Run(tc.name+"/EncryptTo/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				benchmarkOutput, _ = c.EncryptTo(encryptDst[:0], plaintext)
			}
		})
		b.Run(tc.name+"/DecryptTo/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(ciphertext)))
			for b.Loop() {
				benchmarkOutput, _ = c.DecryptTo(decryptDst[:0], ciphertext)
			}
		})
		b.Run(tc.name+"/EncryptToWithIV/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				benchmarkOutput, _ = c.EncryptToWithIV(encryptDst[:0], plaintext, tc.iv)
			}
		})
		b.Run(tc.name+"/DecryptToWithIV/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(ciphertext)))
			for b.Loop() {
				benchmarkOutput, _ = c.DecryptToWithIV(decryptDst[:0], ciphertext, tc.iv)
			}
		})
	}
}

func BenchmarkCipherPerMessageIV(b *testing.B) {
	key := make([]byte, KeySize128)
	iv := make([]byte, 16)
	plaintext := make([]byte, 1024)
	c, err := New(ModeCBC, key, iv, nil)
	if err != nil {
		b.Fatal(err)
	}
	ciphertext, err := c.Encrypt(plaintext)
	if err != nil {
		b.Fatal(err)
	}
	encryptDst := make([]byte, 0, len(ciphertext))
	decryptDst := make([]byte, 0, len(ciphertext))

	b.Run("New/EncryptTo/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(plaintext)))
		for b.Loop() {
			fresh, newErr := New(ModeCBC, key, iv, nil)
			if newErr != nil {
				b.Fatal(newErr)
			}
			benchmarkOutput, _ = fresh.EncryptTo(encryptDst[:0], plaintext)
		}
	})
	b.Run("Reuse/EncryptToWithIV/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(plaintext)))
		for b.Loop() {
			benchmarkOutput, _ = c.EncryptToWithIV(encryptDst[:0], plaintext, iv)
		}
	})
	b.Run("New/DecryptTo/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(ciphertext)))
		for b.Loop() {
			fresh, newErr := New(ModeCBC, key, iv, nil)
			if newErr != nil {
				b.Fatal(newErr)
			}
			benchmarkOutput, _ = fresh.DecryptTo(decryptDst[:0], ciphertext)
		}
	})
	b.Run("Reuse/DecryptToWithIV/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(ciphertext)))
		for b.Loop() {
			benchmarkOutput, _ = c.DecryptToWithIV(decryptDst[:0], ciphertext, iv)
		}
	})
}

func BenchmarkCipherStreamTail(b *testing.B) {
	key := make([]byte, KeySize128)
	iv := make([]byte, 16)
	plaintext := make([]byte, 1019)

	for _, tc := range []struct {
		name string
		mode Mode
	}{
		{name: "CFB", mode: ModeCFB},
		{name: "OFB", mode: ModeOFB},
	} {
		c, err := New(tc.mode, key, iv, nil)
		if err != nil {
			b.Fatal(err)
		}
		ciphertext, err := c.Encrypt(plaintext)
		if err != nil {
			b.Fatal(err)
		}
		encryptDst := make([]byte, 0, len(ciphertext))
		decryptDst := make([]byte, 0, len(plaintext))

		b.Run(tc.name+"/EncryptToWithIV/1019B", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				benchmarkOutput, _ = c.EncryptToWithIV(encryptDst[:0], plaintext, iv)
			}
		})
		b.Run(tc.name+"/DecryptToWithIV/1019B", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(ciphertext)))
			for b.Loop() {
				benchmarkOutput, _ = c.DecryptToWithIV(decryptDst[:0], ciphertext, iv)
			}
		})
	}
}

func BenchmarkCipherReuseWithPadding(b *testing.B) {
	c, err := New(ModeCBC, make([]byte, KeySize128), make([]byte, 16), padding.PKCS7)
	if err != nil {
		b.Fatal(err)
	}
	plaintext := make([]byte, 1000)
	ciphertext, err := c.Encrypt(plaintext)
	if err != nil {
		b.Fatal(err)
	}
	encryptDst := make([]byte, 0, len(ciphertext))
	decryptDst := make([]byte, 0, len(ciphertext))

	b.Run("Encrypt/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(plaintext)))
		for b.Loop() {
			benchmarkOutput, _ = c.Encrypt(plaintext)
		}
	})
	b.Run("Decrypt/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(ciphertext)))
		for b.Loop() {
			benchmarkOutput, _ = c.Decrypt(ciphertext)
		}
	})
	b.Run("EncryptTo/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(plaintext)))
		for b.Loop() {
			benchmarkOutput, _ = c.EncryptTo(encryptDst[:0], plaintext)
		}
	})
	b.Run("DecryptTo/1KB", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(ciphertext)))
		for b.Loop() {
			benchmarkOutput, _ = c.DecryptTo(decryptDst[:0], ciphertext)
		}
	})
}

func BenchmarkAEADReuse(b *testing.B) {
	plaintext := make([]byte, 1024)
	additionalData := make([]byte, 32)
	nonce := make([]byte, AESGCMSIVNonceSize)

	for _, tc := range []struct {
		new  func() (AEADCipher, error)
		name string
	}{
		{
			name: "GCM",
			new: func() (AEADCipher, error) {
				return NewGCM(make([]byte, KeySize128), nonce, additionalData)
			},
		},
		{
			name: "SIV",
			new: func() (AEADCipher, error) {
				return NewSIV(make([]byte, SIVKeySize128))
			},
		},
		{
			name: "AES-GCM-SIV",
			new: func() (AEADCipher, error) {
				return NewAESGCMSIV(make([]byte, AESGCMSIVKeySize128))
			},
		},
	} {
		aead, err := tc.new()
		if err != nil {
			b.Fatal(err)
		}
		sealNonce := nonce
		if aead.NonceSize() == 0 {
			sealNonce = nil
		}
		ciphertext := aead.Seal(nil, sealNonce, plaintext, additionalData)
		sealDst := make([]byte, 0, len(ciphertext))
		openDst := make([]byte, 0, len(plaintext))

		b.Run(tc.name+"/Seal/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(plaintext)))
			for b.Loop() {
				benchmarkOutput = aead.Seal(sealDst[:0], sealNonce, plaintext, additionalData)
			}
		})
		b.Run(tc.name+"/Open/1KB", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(ciphertext)))
			for b.Loop() {
				benchmarkOutput, _ = aead.Open(openDst[:0], sealNonce, ciphertext, additionalData)
			}
		})
	}
}

func BenchmarkRecords(b *testing.B) {
	for _, mode := range []Mode{ModeCBC, ModeCTR, ModeCFB, ModeOFB, ModeIGE, ModeECB} {
		name := []string{"", "CBC", "CFB", "CTR", "ECB", "IGE", "OFB"}[mode]
		b.Run(name, func(b *testing.B) {
			iv := make([]byte, 16)
			if mode == ModeIGE {
				iv = make([]byte, IGEIVSize)
			}
			c, err := New(mode, make([]byte, KeySize256), iv, nil)
			if err != nil {
				b.Fatal(err)
			}
			for _, size := range []int{16, 64, 256, 16384, 1 << 20} {
				b.Run(strconv.Itoa(size), func(b *testing.B) {
					src := bytes.Repeat([]byte{0x23}, size)
					dst := make([]byte, 0, size)
					b.SetBytes(int64(size))
					b.ReportAllocs()
					for b.Loop() {
						enc, encErr := c.EncryptTo(dst, src)
						if encErr != nil {
							b.Fatal(encErr)
						}
						out, decErr := c.DecryptTo(enc[:0], enc)
						if decErr != nil || !bytes.Equal(out, src) {
							b.Fatal("round trip failed", decErr)
						}
					}
				})
			}
		})
	}
}
