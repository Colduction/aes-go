package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/colduction/aes-go/padding"
)

func alternateIV(mode Mode, base []byte, seed byte) []byte {
	if mode == ModeECB {
		return nil
	}
	iv := bytes.Clone(base)
	for i := range iv {
		iv[i] ^= seed
	}
	return iv
}

func TestCipherPerMessageIV(t *testing.T) {
	key := []byte("0123456789abcdef")
	prefix := []byte("prefix:")

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			iv := alternateIV(tc.mode, tc.iv, 0xa5)
			originalIV := bytes.Clone(iv)
			wantCiphertext := referenceEncrypt(t, tc.mode, key, iv, tc.plaintext)

			dst := make([]byte, len(prefix), len(prefix)+len(wantCiphertext))
			copy(dst, prefix)
			got, err := c.EncryptToWithIV(dst, tc.plaintext, iv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(prefix), wantCiphertext...)) {
				t.Fatalf("EncryptToWithIV = %x, want prefix and %x", got, wantCiphertext)
			}
			if !bytes.Equal(iv, originalIV) {
				t.Fatalf("EncryptToWithIV changed IV: %x", iv)
			}

			inPlace := bytes.Clone(tc.plaintext)
			got, err = c.EncryptToWithIV(inPlace[:0], inPlace, iv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, wantCiphertext) {
				t.Fatalf("in-place EncryptToWithIV = %x, want %x", got, wantCiphertext)
			}

			dst = make([]byte, len(prefix), len(prefix)+len(wantCiphertext))
			copy(dst, prefix)
			got, err = c.DecryptToWithIV(dst, wantCiphertext, iv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(prefix), tc.plaintext...)) {
				t.Fatalf("DecryptToWithIV = %x, want prefix and plaintext", got)
			}

			inPlace = bytes.Clone(wantCiphertext)
			got, err = c.DecryptToWithIV(inPlace[:0], inPlace, iv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("in-place DecryptToWithIV = %x, want %x", got, tc.plaintext)
			}

			defaultCiphertext := referenceEncrypt(t, tc.mode, key, tc.iv, tc.plaintext)
			got, err = c.Encrypt(tc.plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, defaultCiphertext) {
				t.Fatalf("default IV changed: Encrypt = %x, want %x", got, defaultCiphertext)
			}
			got, err = c.Decrypt(defaultCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("default IV changed: Decrypt = %x, want %x", got, tc.plaintext)
			}
		})
	}
}

func TestCipherPerMessageIVPadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	defaultIV := testIV(stdaes.BlockSize)
	iv := alternateIV(ModeCBC, defaultIV, 0x5a)
	c, err := New(ModeCBC, key, defaultIV, padding.PKCS7)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("per-message padded plaintext")
	ciphertext, err := c.EncryptToWithIV(nil, plaintext, iv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.DecryptToWithIV(ciphertext[:0], ciphertext, iv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptToWithIV = %x, want %x", got, plaintext)
	}
}

func TestCipherPerMessageIVValidation(t *testing.T) {
	key := []byte("0123456789abcdef")
	prefix := []byte("unchanged")
	tests := []struct {
		err  error
		name string
		iv   []byte
		mode Mode
	}{
		{name: "CBC", mode: ModeCBC, iv: make([]byte, stdaes.BlockSize-1), err: IvSizeError(stdaes.BlockSize - 1)},
		{name: "CFB", mode: ModeCFB, iv: make([]byte, stdaes.BlockSize-1), err: IvSizeError(stdaes.BlockSize - 1)},
		{name: "CTR", mode: ModeCTR, iv: make([]byte, stdaes.BlockSize-1), err: IvSizeError(stdaes.BlockSize - 1)},
		{name: "ECB", mode: ModeECB, iv: []byte{1}, err: ErrUnexpectedIV},
		{name: "IGE", mode: ModeIGE, iv: make([]byte, IGEIVSize-1), err: IgeIvSizeError(IGEIVSize - 1)},
		{name: "OFB", mode: ModeOFB, iv: make([]byte, stdaes.BlockSize-1), err: IvSizeError(stdaes.BlockSize - 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defaultIV := testIV(stdaes.BlockSize)
			switch tc.mode {
			case ModeECB:
				defaultIV = nil
			case ModeIGE:
				defaultIV = testIV(IGEIVSize)
			}
			c, err := New(tc.mode, key, defaultIV, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.EncryptToWithIV(prefix, nil, tc.iv)
			if !errors.Is(err, tc.err) || !bytes.Equal(got, prefix) {
				t.Fatalf("EncryptToWithIV = (%x, %v), want unchanged prefix and %v", got, err, tc.err)
			}
			got, err = c.DecryptToWithIV(prefix, nil, tc.iv)
			if !errors.Is(err, tc.err) || !bytes.Equal(got, prefix) {
				t.Fatalf("DecryptToWithIV = (%x, %v), want unchanged prefix and %v", got, err, tc.err)
			}
		})
	}

	c := &Cipher{mode: Mode(255)}
	if _, err := c.EncryptToWithIV(prefix, nil, nil); !errors.Is(err, ErrUnknownMode) {
		t.Fatalf("EncryptToWithIV unknown mode error = %v, want %v", err, ErrUnknownMode)
	}
	if _, err := c.DecryptToWithIV(prefix, nil, nil); !errors.Is(err, ErrUnknownMode) {
		t.Fatalf("DecryptToWithIV unknown mode error = %v, want %v", err, ErrUnknownMode)
	}
}

func TestCipherPerMessageIVOutputOverlap(t *testing.T) {
	key := []byte("0123456789abcdef")
	defaultIV := testIV(stdaes.BlockSize)
	plaintext := []byte("0123456789abcdef")
	c, err := New(ModeCBC, key, defaultIV, nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := c.EncryptToWithIV(nil, plaintext, defaultIV)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("Encrypt", func(t *testing.T) {
		buf := make([]byte, 2*stdaes.BlockSize)
		copy(buf, defaultIV)
		original := bytes.Clone(buf[:stdaes.BlockSize])
		mustPanic(t, func() {
			_, _ = c.EncryptToWithIV(buf[:0], plaintext, buf[:stdaes.BlockSize])
		})
		if !bytes.Equal(buf[:stdaes.BlockSize], original) {
			t.Fatal("EncryptToWithIV modified overlapping IV before panic")
		}
	})

	t.Run("Decrypt", func(t *testing.T) {
		buf := make([]byte, 2*stdaes.BlockSize)
		copy(buf, defaultIV)
		original := bytes.Clone(buf[:stdaes.BlockSize])
		mustPanic(t, func() {
			_, _ = c.DecryptToWithIV(buf[1:1], ciphertext, buf[:stdaes.BlockSize])
		})
		if !bytes.Equal(buf[:stdaes.BlockSize], original) {
			t.Fatal("DecryptToWithIV modified overlapping IV before panic")
		}
	})

	t.Run("Prefix", func(t *testing.T) {
		buf := make([]byte, stdaes.BlockSize, 2*stdaes.BlockSize)
		copy(buf, defaultIV)
		got, err := c.EncryptToWithIV(buf, plaintext, buf[:stdaes.BlockSize])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:stdaes.BlockSize], defaultIV) {
			t.Fatal("EncryptToWithIV modified non-overlapping IV prefix")
		}
	})
}

type mutatingPadding struct{}

func (mutatingPadding) Pad(b []byte, _ int) ([]byte, error) {
	b[0] ^= 0xff
	return b, nil
}

func (mutatingPadding) String() string {
	return "mutatingPadding"
}

func (mutatingPadding) Unpad(b []byte, _ int) ([]byte, error) {
	return b, nil
}

type appendingPadding struct{}

func (appendingPadding) Pad(b []byte, _ int) ([]byte, error) {
	return append(b, make([]byte, stdaes.BlockSize-len(b))...), nil
}

func (appendingPadding) String() string {
	return "appendingPadding"
}

func (appendingPadding) Unpad(b []byte, _ int) ([]byte, error) {
	return b, nil
}

func TestCipherPerMessageIVProtectsIVFromPadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	t.Run("Length", func(t *testing.T) {
		c, err := New(ModeCBC, key, iv, mutatingPadding{})
		if err != nil {
			t.Fatal(err)
		}
		aliased := bytes.Clone(iv)
		original := bytes.Clone(aliased)
		prefix := []byte("prefix")

		mustPanic(t, func() {
			_, _ = c.EncryptToWithIV(prefix, aliased, aliased)
		})
		if !bytes.Equal(aliased, original) {
			t.Fatal("EncryptToWithIV let padding modify an aliased IV")
		}
	})

	t.Run("Capacity", func(t *testing.T) {
		c, err := New(ModeCBC, key, iv, appendingPadding{})
		if err != nil {
			t.Fatal(err)
		}
		backing := make([]byte, 1+stdaes.BlockSize)
		copy(backing[1:], iv)
		messageIV := backing[1:]
		originalIV := bytes.Clone(messageIV)

		if _, err := c.EncryptToWithIV(nil, backing[:1], messageIV); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(messageIV, originalIV) {
			t.Fatal("EncryptToWithIV let padding extend into adjacent IV capacity")
		}
	})
}

func TestCipherPerMessageIVConcurrentReuse(t *testing.T) {
	key := []byte("0123456789abcdef")

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			type vector struct {
				iv         []byte
				ciphertext []byte
			}
			vectors := make([]vector, 8)
			for i := range vectors {
				vectors[i].iv = alternateIV(tc.mode, tc.iv, byte(i+1))
				vectors[i].ciphertext = referenceEncrypt(t, tc.mode, key, vectors[i].iv, tc.plaintext)
			}

			errs := make(chan error, len(vectors))
			var wg sync.WaitGroup
			for _, v := range vectors {
				wg.Go(func() {
					encrypted := make([]byte, 0, len(v.ciphertext))
					decrypted := make([]byte, 0, len(tc.plaintext))
					for range 100 {
						got, encryptErr := c.EncryptToWithIV(encrypted[:0], tc.plaintext, v.iv)
						if encryptErr != nil || !bytes.Equal(got, v.ciphertext) {
							errs <- errors.New("concurrent per-message encryption failed")
							return
						}
						got, decryptErr := c.DecryptToWithIV(decrypted[:0], v.ciphertext, v.iv)
						if decryptErr != nil || !bytes.Equal(got, tc.plaintext) {
							errs <- errors.New("concurrent per-message decryption failed")
							return
						}
					}
				})
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Error(err)
			}
		})
	}
}

func TestCipherPerMessageIVZeroAllocations(t *testing.T) {
	key := []byte("0123456789abcdef")
	plaintext := make([]byte, 1024)

	for _, tc := range classicModeTests() {
		if tc.mode == ModeCTR {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			iv := alternateIV(tc.mode, tc.iv, 0xa5)
			ciphertext, err := c.EncryptToWithIV(nil, plaintext, iv)
			if err != nil {
				t.Fatal(err)
			}
			encrypted := make([]byte, 0, len(ciphertext))
			decrypted := make([]byte, 0, len(plaintext))

			encryptAllocs := testing.AllocsPerRun(100, func() {
				classicAllocationOutput, _ = c.EncryptToWithIV(encrypted[:0], plaintext, iv)
			})
			decryptAllocs := testing.AllocsPerRun(100, func() {
				classicAllocationOutput, _ = c.DecryptToWithIV(decrypted[:0], ciphertext, iv)
			})
			if encryptAllocs != 0 || decryptAllocs != 0 {
				t.Fatalf("allocations EncryptToWithIV=%g DecryptToWithIV=%g, want zero", encryptAllocs, decryptAllocs)
			}
		})
	}
}

func TestCipherFIPSOnlyProhibitsDirectModes(t *testing.T) {
	if !fips140.Enforced() {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCipherFIPSOnlyProhibitsDirectModes$", "-test.v")
		cmd.Env = append(cmd.Environ(), "GODEBUG=fips140=only")
		if out, err := cmd.CombinedOutput(); err != nil {
			if bytes.Contains(out, []byte("fips140: FIPS 140-3 mode ")) {
				t.Skipf("FIPS 140-only mode unavailable: %s", out)
			}
			t.Fatalf("fips140=only subprocess failed: %v\n%s", err, out)
		}
		return
	}

	key := make([]byte, KeySize128)
	iv := make([]byte, stdaes.BlockSize)
	tests := []struct {
		want string
		mode Mode
	}{
		{mode: ModeCFB, want: "crypto/cipher: use of CFB is not allowed in FIPS 140-only mode"},
		{mode: ModeOFB, want: "crypto/cipher: use of OFB is not allowed in FIPS 140-only mode"},
	}
	for _, tc := range tests {
		func() {
			defer func() {
				if got := recover(); got != tc.want {
					t.Fatalf("New(%v) panic = %v, want %q", tc.mode, got, tc.want)
				}
			}()
			_, _ = New(tc.mode, key, iv, nil)
		}()
	}

	fips140.WithoutEnforcement(func() {
		for _, mode := range []Mode{ModeCFB, ModeOFB} {
			if _, err := New(mode, key, iv, nil); err != nil {
				t.Errorf("New(%v) with enforcement bypass: %v", mode, err)
			}
		}
	})
}
