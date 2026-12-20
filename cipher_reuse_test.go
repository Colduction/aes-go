package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"crypto/cipher"
	"errors"
	"runtime"
	"sync"
	"testing"

	aesinternal "github.com/colduction/aes-go/internal/aes"
	"github.com/colduction/aes-go/padding"
)

type classicModeTest struct {
	name      string
	iv        []byte
	plaintext []byte
	mode      Mode
}

type noResetBlock struct {
	cipher.Block
}

func (b noResetBlock) NewCBCDecrypter(iv []byte) cipher.BlockMode {
	return noResetBlockMode{cipher.NewCBCDecrypter(b.Block, iv)}
}

type noResetBlockMode struct {
	cipher.BlockMode
}

func classicModeTests() []classicModeTest {
	blockPlaintext := bytes.Repeat([]byte("0123456789abcdef"), 2)
	streamPlaintext := []byte("stream modes accept partial final blocks")
	return []classicModeTest{
		{name: "CBC", mode: ModeCBC, iv: testIV(stdaes.BlockSize), plaintext: blockPlaintext},
		{name: "CFB", mode: ModeCFB, iv: testIV(stdaes.BlockSize), plaintext: streamPlaintext},
		{name: "CTR", mode: ModeCTR, iv: testIV(stdaes.BlockSize), plaintext: streamPlaintext},
		{name: "ECB", mode: ModeECB, plaintext: blockPlaintext},
		{name: "IGE", mode: ModeIGE, iv: testIV(IGEIVSize), plaintext: blockPlaintext},
		{name: "OFB", mode: ModeOFB, iv: testIV(stdaes.BlockSize), plaintext: streamPlaintext},
	}
}

func testIV(n int) []byte {
	iv := make([]byte, n)
	for i := range iv {
		iv[i] = byte(i + 1)
	}
	return iv
}

func referenceEncrypt(t *testing.T, mode Mode, key, iv, plaintext []byte) []byte {
	t.Helper()
	block, err := stdaes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, len(plaintext))
	switch mode {
	case ModeCBC:
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(dst, plaintext)
	case ModeCFB, ModeOFB:
		feedback := bytes.Clone(iv)
		for i, p := range plaintext {
			j := i % stdaes.BlockSize
			if j == 0 {
				block.Encrypt(feedback, feedback)
			}
			dst[i] = p ^ feedback[j]
			if mode == ModeCFB {
				feedback[j] = dst[i]
			}
		}
	case ModeCTR:
		cipher.NewCTR(block, iv).XORKeyStream(dst, plaintext)
	case ModeECB:
		for i := 0; i < len(plaintext); i += stdaes.BlockSize {
			block.Encrypt(dst[i:i+stdaes.BlockSize], plaintext[i:i+stdaes.BlockSize])
		}
	case ModeIGE:
		aesinternal.NewIGEEncrypter(block, iv).CryptBlocks(dst, plaintext)
	default:
		t.Fatalf("unknown test mode %d", mode)
	}
	return dst
}

func TestCipherAppendModes(t *testing.T) {
	key := []byte("0123456789abcdef")
	prefix := []byte("prefix:")

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantCiphertext := referenceEncrypt(t, tc.mode, key, tc.iv, tc.plaintext)

			got, err := c.Encrypt(tc.plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, wantCiphertext) {
				t.Fatalf("Encrypt() = %x, want %x", got, wantCiphertext)
			}

			dst := make([]byte, len(prefix), len(prefix)+len(wantCiphertext))
			copy(dst, prefix)
			got, err = c.EncryptTo(dst, tc.plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:len(prefix)], prefix) {
				t.Fatalf("EncryptTo changed prefix: %x", got[:len(prefix)])
			}
			if !bytes.Equal(got[len(prefix):], wantCiphertext) {
				t.Fatalf("EncryptTo tail = %x, want %x", got[len(prefix):], wantCiphertext)
			}

			inPlace := bytes.Clone(tc.plaintext)
			got, err = c.EncryptTo(inPlace[:0], inPlace)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, wantCiphertext) {
				t.Fatalf("in-place EncryptTo = %x, want %x", got, wantCiphertext)
			}

			inPlace = make([]byte, len(prefix)+len(tc.plaintext))
			copy(inPlace, prefix)
			copy(inPlace[len(prefix):], tc.plaintext)
			got, err = c.EncryptTo(inPlace[:len(prefix)], inPlace[len(prefix):])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(prefix), wantCiphertext...)) {
				t.Fatalf("prefixed in-place EncryptTo = %x, want prefix and ciphertext", got)
			}

			got, err = c.Decrypt(wantCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("Decrypt() = %x, want %x", got, tc.plaintext)
			}

			dst = make([]byte, len(prefix), len(prefix)+len(tc.plaintext))
			copy(dst, prefix)
			got, err = c.DecryptTo(dst, wantCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:len(prefix)], prefix) {
				t.Fatalf("DecryptTo changed prefix: %x", got[:len(prefix)])
			}
			if !bytes.Equal(got[len(prefix):], tc.plaintext) {
				t.Fatalf("DecryptTo tail = %x, want %x", got[len(prefix):], tc.plaintext)
			}

			inPlace = bytes.Clone(wantCiphertext)
			got, err = c.DecryptTo(inPlace[:0], inPlace)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("in-place DecryptTo = %x, want %x", got, tc.plaintext)
			}

			inPlace = make([]byte, len(prefix)+len(wantCiphertext))
			copy(inPlace, prefix)
			copy(inPlace[len(prefix):], wantCiphertext)
			got, err = c.DecryptTo(inPlace[:len(prefix)], inPlace[len(prefix):])
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(prefix), tc.plaintext...)) {
				t.Fatalf("prefixed in-place DecryptTo = %x, want prefix and plaintext", got)
			}
		})
	}
}

func TestCipherAppendPadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	plaintext := []byte("non-aligned plaintext")
	padded, err := padding.PKCS7.Pad(plaintext, stdaes.BlockSize)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("prefix:")

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, padding.PKCS7)
			if err != nil {
				t.Fatal(err)
			}
			wantCiphertext := referenceEncrypt(t, tc.mode, key, tc.iv, padded)

			dst := make([]byte, len(prefix), len(prefix)+len(wantCiphertext))
			copy(dst, prefix)
			got, err := c.EncryptTo(dst, plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:len(prefix)], prefix) {
				t.Fatalf("EncryptTo changed prefix: %x", got[:len(prefix)])
			}
			if !bytes.Equal(got[len(prefix):], wantCiphertext) {
				t.Fatalf("EncryptTo tail = %x, want %x", got[len(prefix):], wantCiphertext)
			}

			dst = make([]byte, len(prefix), len(prefix)+len(padded))
			copy(dst, prefix)
			got, err = c.DecryptTo(dst, wantCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(prefix), plaintext...)) {
				t.Fatalf("DecryptTo = %x, want prefix and plaintext", got)
			}

			inPlace := bytes.Clone(wantCiphertext)
			got, err = c.DecryptTo(inPlace[:0], inPlace)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("in-place DecryptTo = %x, want %x", got, plaintext)
			}
		})
	}
}

var errTestPadding = errors.New("test padding failure")

type markerPadding struct{}

func (markerPadding) Pad(b []byte, _ int) ([]byte, error) {
	padded := make([]byte, len(b)+2)
	padded[0] = 0xa5
	copy(padded[1:], b)
	padded[len(padded)-1] = 0x5a
	return padded, nil
}

func (markerPadding) String() string {
	return "markerPadding"
}

func (markerPadding) Unpad(b []byte, _ int) ([]byte, error) {
	if len(b) < 2 || b[0] != 0xa5 || b[len(b)-1] != 0x5a {
		return nil, errTestPadding
	}
	return b[1 : len(b)-1], nil
}

type failingPadding struct{}

func (failingPadding) Pad([]byte, int) ([]byte, error) {
	return nil, errTestPadding
}

func (failingPadding) String() string {
	return "failingPadding"
}

func (failingPadding) Unpad(b []byte, _ int) ([]byte, error) {
	return b[:1], errTestPadding
}

func TestCipherCustomPadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	plaintext := []byte("custom padding")
	c, err := New(ModeCTR, key, iv, markerPadding{})
	if err != nil {
		t.Fatal(err)
	}
	padded, err := (markerPadding{}).Pad(plaintext, stdaes.BlockSize)
	if err != nil {
		t.Fatal(err)
	}
	wantCiphertext := referenceEncrypt(t, ModeCTR, key, iv, padded)

	got, err := c.EncryptTo([]byte("prefix:"), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[len("prefix:"):], wantCiphertext) {
		t.Fatalf("custom padded ciphertext = %x, want %x", got[len("prefix:"):], wantCiphertext)
	}
	got, err = c.DecryptTo([]byte("prefix:"), wantCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append([]byte("prefix:"), plaintext...)) {
		t.Fatalf("custom unpadding = %x, want prefix and plaintext", got)
	}

	c, err = New(ModeCBC, key, iv, markerPadding{})
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("unchanged")
	got, err = c.EncryptTo(prefix, bytes.Repeat([]byte{1}, stdaes.BlockSize))
	var dataErr InvalidDataError
	if !errors.As(err, &dataErr) || dataErr != InvalidDataError(stdaes.BlockSize+2) {
		t.Fatalf("EncryptTo error = %v, want InvalidDataError(%d)", err, stdaes.BlockSize+2)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("EncryptTo error result = %x, want %x", got, prefix)
	}

	c, err = New(ModeCTR, key, iv, failingPadding{})
	if err != nil {
		t.Fatal(err)
	}
	got, err = c.EncryptTo(prefix, plaintext)
	if !errors.Is(err, errTestPadding) || !bytes.Equal(got, prefix) {
		t.Fatalf("EncryptTo padding failure = (%x, %v), want unchanged prefix and %v", got, err, errTestPadding)
	}
}

func TestCipherDecryptToClearsFailedUnpadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	plaintext := bytes.Repeat([]byte{0x42}, 31)
	plainCipher, err := New(ModeCTR, key, iv, nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := plainCipher.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(ModeCTR, key, iv, failingPadding{})
	if err != nil {
		t.Fatal(err)
	}

	prefix := []byte("prefix:")
	dst := make([]byte, len(prefix), len(prefix)+len(ciphertext))
	copy(dst, prefix)
	got, err := c.DecryptTo(dst, ciphertext)
	if !errors.Is(err, errTestPadding) {
		t.Fatalf("DecryptTo error = %v, want %v", err, errTestPadding)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatalf("DecryptTo error result = %x, want %x", got, prefix)
	}
	full := got[:cap(got)]
	if !bytes.Equal(full[len(prefix):], make([]byte, len(ciphertext))) {
		t.Fatalf("DecryptTo left plaintext after unpadding failure: %x", full[len(prefix):])
	}

	inPlace := bytes.Clone(ciphertext)
	got, err = c.DecryptTo(inPlace[:0], inPlace)
	if !errors.Is(err, errTestPadding) {
		t.Fatalf("in-place DecryptTo error = %v, want %v", err, errTestPadding)
	}
	if len(got) != 0 || cap(got) != cap(inPlace) {
		t.Fatalf("in-place DecryptTo result has len %d and cap %d, want 0 and %d", len(got), cap(got), cap(inPlace))
	}
	if !bytes.Equal(inPlace, make([]byte, len(inPlace))) {
		t.Fatalf("in-place DecryptTo left plaintext after unpadding failure: %x", inPlace)
	}

	got, err = c.Decrypt(ciphertext)
	if !errors.Is(err, errTestPadding) || got != nil {
		t.Fatalf("Decrypt() = (%#v, %v), want (nil, %v)", got, err, errTestPadding)
	}
}

func TestCipherRejectsInexactOverlap(t *testing.T) {
	key := []byte("0123456789abcdef")

	for _, tc := range classicModeTests() {
		t.Run(tc.name+"/Encrypt", func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(tc.plaintext)+1)
			copy(buf[1:], tc.plaintext)
			mustPanic(t, func() {
				_, _ = c.EncryptTo(buf[:0], buf[1:])
			})
		})

		t.Run(tc.name+"/Decrypt", func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext := referenceEncrypt(t, tc.mode, key, tc.iv, tc.plaintext)
			buf := make([]byte, len(ciphertext)+1)
			copy(buf[1:], ciphertext)
			mustPanic(t, func() {
				_, _ = c.DecryptTo(buf[:0], buf[1:])
			})
		})
	}

	t.Run("PaddingOriginalPlaintext", func(t *testing.T) {
		c, err := New(ModeCBC, key, testIV(stdaes.BlockSize), padding.PKCS7)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, stdaes.BlockSize+1)
		mustPanic(t, func() {
			_, _ = c.EncryptTo(buf[:0], buf[1:stdaes.BlockSize])
		})
	})
}

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("call did not panic")
		}
	}()
	f()
}

func TestCipherValidation(t *testing.T) {
	key := []byte("0123456789abcdef")
	prefix := []byte("prefix")

	if _, err := New(Mode(255), key, testIV(stdaes.BlockSize), nil); !errors.Is(err, ErrUnknownMode) {
		t.Fatalf("New unknown mode error = %v, want %v", err, ErrUnknownMode)
	}
	if _, err := New(Mode(255), key[:1], nil, nil); err != KeySizeError(1) {
		t.Fatalf("New invalid key and mode error = %v, want %v", err, KeySizeError(1))
	}

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.EncryptTo(prefix, nil)
			if err != InvalidDataError(0) || !bytes.Equal(got, prefix) {
				t.Fatalf("EncryptTo empty = (%x, %v), want unchanged prefix and InvalidDataError(0)", got, err)
			}
			got, err = c.DecryptTo(prefix, nil)
			if err != InvalidCiphertextError(0) || !bytes.Equal(got, prefix) {
				t.Fatalf("DecryptTo empty = (%x, %v), want unchanged prefix and InvalidCiphertextError(0)", got, err)
			}

			if tc.mode == ModeCBC || tc.mode == ModeECB || tc.mode == ModeIGE {
				got, err = c.EncryptTo(prefix, []byte("not aligned"))
				var dataErr InvalidDataError
				if !errors.As(err, &dataErr) || !bytes.Equal(got, prefix) {
					t.Fatalf("EncryptTo unaligned = (%x, %v), want unchanged prefix and InvalidDataError", got, err)
				}
				got, err = c.DecryptTo(prefix, []byte("not aligned"))
				var ciphertextErr InvalidCiphertextError
				if !errors.As(err, &ciphertextErr) || !bytes.Equal(got, prefix) {
					t.Fatalf("DecryptTo unaligned = (%x, %v), want unchanged prefix and InvalidCiphertextError", got, err)
				}
			}
		})
	}
}

func TestCipherOwnsKeyAndIV(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	originalKey, originalIV := bytes.Clone(key), bytes.Clone(iv)
	c, err := New(ModeCTR, key, iv, nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("immutable constructor inputs")
	want := referenceEncrypt(t, ModeCTR, originalKey, originalIV, plaintext)
	clear(key)
	clear(iv)

	got, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encrypt after input mutation = %x, want %x", got, want)
	}
}

func TestCipherConcurrentReuse(t *testing.T) {
	key := []byte("0123456789abcdef")

	for _, tc := range classicModeTests() {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantCiphertext := referenceEncrypt(t, tc.mode, key, tc.iv, tc.plaintext)
			errs := make(chan error, 8)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					encrypted := make([]byte, 0, len(wantCiphertext))
					decrypted := make([]byte, 0, len(tc.plaintext))
					for range 100 {
						got, encryptErr := c.EncryptTo(encrypted[:0], tc.plaintext)
						if encryptErr != nil || !bytes.Equal(got, wantCiphertext) {
							errs <- errors.New("concurrent encryption failed")
							return
						}
						got, decryptErr := c.DecryptTo(decrypted[:0], wantCiphertext)
						if decryptErr != nil || !bytes.Equal(got, tc.plaintext) {
							errs <- errors.New("concurrent decryption failed")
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

func TestCipherCBCRestartsAfterPoolCollection(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	plaintext := bytes.Repeat([]byte{0x42}, stdaes.BlockSize*2)
	c, err := New(ModeCBC, key, iv, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.pool = new(sync.Pool)
	ciphertext, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Decrypt(ciphertext); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	runtime.GC()

	dst := make([]byte, 0, len(plaintext))
	got, err := c.DecryptTo(dst, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptTo after pool collection = %x, want %x", got, plaintext)
	}
}

func TestCipherCBCDecrypterWithoutReset(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	block, err := stdaes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	c := &Cipher{
		block: noResetBlock{block},
		mode:  ModeCBC,
		pool:  new(sync.Pool),
	}
	copy(c.iv[:], iv)
	plaintext := bytes.Repeat([]byte{0x42}, stdaes.BlockSize*2)
	ciphertext, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		got, decryptErr := c.Decrypt(ciphertext)
		if decryptErr != nil {
			t.Fatal(decryptErr)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("Decrypt = %x, want %x", got, plaintext)
		}
	}
}

var classicAllocationOutput []byte

func TestCipherAppendZeroAllocations(t *testing.T) {
	key := []byte("0123456789abcdef")
	plaintext := make([]byte, 1024)

	for _, tc := range classicModeTests() {
		if tc.mode == ModeCTR || tc.mode == ModeOFB {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.mode, key, tc.iv, nil)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, err := c.Encrypt(plaintext)
			if err != nil {
				t.Fatal(err)
			}
			encrypted := make([]byte, 0, len(ciphertext))
			decrypted := make([]byte, 0, len(plaintext))
			inPlace := make([]byte, len(plaintext))

			encryptAllocs := testing.AllocsPerRun(100, func() {
				classicAllocationOutput, _ = c.EncryptTo(encrypted[:0], plaintext)
			})
			decryptAllocs := testing.AllocsPerRun(100, func() {
				classicAllocationOutput, _ = c.DecryptTo(decrypted[:0], ciphertext)
			})
			inPlaceAllocs := testing.AllocsPerRun(100, func() {
				copy(inPlace, plaintext)
				classicAllocationOutput, _ = c.EncryptTo(inPlace[:0], inPlace)
			})
			if encryptAllocs != 0 || decryptAllocs != 0 || inPlaceAllocs != 0 {
				t.Fatalf("allocations EncryptTo=%g DecryptTo=%g in-place=%g, want zero", encryptAllocs, decryptAllocs, inPlaceAllocs)
			}
		})
	}

	c, err := New(ModeCBC, key, testIV(stdaes.BlockSize), padding.PKCS7)
	if err != nil {
		t.Fatal(err)
	}
	paddedPlaintext := make([]byte, 1000)
	ciphertext, err := c.Encrypt(paddedPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	decrypted := make([]byte, 0, len(ciphertext))
	if allocs := testing.AllocsPerRun(100, func() {
		classicAllocationOutput, _ = c.DecryptTo(decrypted[:0], ciphertext)
	}); allocs != 0 {
		t.Fatalf("padded CBC DecryptTo allocations = %g, want zero", allocs)
	}
}
