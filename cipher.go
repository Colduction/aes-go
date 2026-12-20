package aes

import (
	stdaes "crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"runtime"
	"slices"
	"sync"
	"unsafe"

	aesinternal "github.com/colduction/aes-go/internal/aes"
	"github.com/colduction/aes-go/padding"
)

// Cipher is a reusable AES cipher with a fixed mode, expanded key, default IV,
// and padding mode.
// A [Cipher] is safe for concurrent use by multiple goroutines when the
// [padding.Padding] passed to [New] is also safe for concurrent use.
// The package-provided padding implementations satisfy this requirement.
// The zero value is not usable.
type Cipher struct {
	block cipher.Block
	pad   padding.Padding
	pool  *sync.Pool
	iv    [IGEIVSize]byte
	mode  Mode
}

// New returns a new Cipher for the given mode.
//
// The key must be 16, 24, or 32 bytes. The IV must be 16 bytes for most modes
// and [IGEIVSize] bytes for [ModeIGE]. For compatibility, New ignores the IV
// for [ModeECB]. The padding mode may be nil when the input is block aligned.
func New(mode Mode, key, iv []byte, pad padding.Padding) (*Cipher, error) {
	block, err := stdaes.NewCipher(key)
	if err != nil {
		return nil, KeySizeError(len(key))
	}
	switch mode {
	case ModeECB:
	case ModeIGE:
		if len(iv) != IGEIVSize {
			return nil, IgeIvSizeError(len(iv))
		}
	case ModeCBC, ModeCFB, ModeCTR, ModeOFB:
		if len(iv) != stdaes.BlockSize {
			return nil, IvSizeError(len(iv))
		}
	default:
		return nil, ErrUnknownMode
	}
	if fips140.Enforced() {
		switch mode {
		case ModeCFB:
			panic("crypto/cipher: use of CFB is not allowed in FIPS 140-only mode")
		case ModeOFB:
			panic("crypto/cipher: use of OFB is not allowed in FIPS 140-only mode")
		}
	}
	c := &Cipher{block: block, pad: pad, mode: mode}
	copy(c.iv[:], iv)
	if mode == ModeCBC && (runtime.GOARCH != "amd64" || fips140.Enabled()) {
		c.pool = new(sync.Pool)
	}
	return c, nil
}

// Encrypt encrypts plaintext with the default IV passed to [New] and returns
// the ciphertext.
// Use [Cipher.EncryptToWithIV] with a fresh protocol-appropriate IV for each
// independent message.
func (c *Cipher) Encrypt(plaintext []byte) ([]byte, error) {
	return c.EncryptTo(nil, plaintext)
}

// EncryptTo appends the encryption of plaintext to dst and returns the
// extended buffer.
// It uses the default IV passed to [New].
// Use [Cipher.EncryptToWithIV] with a fresh protocol-appropriate IV for each
// independent message.
// The appended output may overlap plaintext exactly, as in
// [Cipher.EncryptTo] with buf[:0] and buf.
// [Cipher.EncryptTo] panics for any other overlap between the appended output and
// plaintext.
// On error, it returns dst unchanged.
func (c *Cipher) EncryptTo(dst, plaintext []byte) ([]byte, error) {
	return c.encryptTo(dst, plaintext, c.iv[:], false)
}

// EncryptToWithIV appends the encryption of plaintext to dst using iv without
// changing the default IV stored in c.
// It reuses c's expanded key and follows the destination, overlap, padding,
// and error rules of [Cipher.EncryptTo].
// Generate a fresh IV for each independently encrypted message.
// The IV must be 16 bytes, or [IGEIVSize] bytes for [ModeIGE].
// [ModeECB] requires an empty IV.
// The appended output must not overlap iv. When padding is configured,
// plaintext must not overlap iv.
// [Cipher.EncryptToWithIV] does not retain or modify the IV.
func (c *Cipher) EncryptToWithIV(dst, plaintext, iv []byte) ([]byte, error) {
	return c.encryptTo(dst, plaintext, iv, true)
}

func (c *Cipher) encryptTo(dst, plaintext, iv []byte, validateIV bool) ([]byte, error) {
	if validateIV {
		if err := c.validateIV(iv); err != nil {
			return dst, err
		}
		if c.pad != nil && anyOverlap(plaintext, iv) {
			panic("aes: invalid buffer overlap")
		}
	}
	if c.mode == ModeCTR && c.pad == nil && len(plaintext) > aesinternal.ShortCTRLimit {
		start := len(dst)
		dst = appendSpace(dst, len(plaintext))
		out := dst[start:]
		if validateIV && anyOverlap(out, iv) || inexactOverlap(out, plaintext) {
			panic("aes: invalid buffer overlap")
		}
		cipher.NewCTR(c.block, iv[:stdaes.BlockSize]).XORKeyStream(out, plaintext)
		return dst, nil
	}
	if len(plaintext) == 0 {
		return dst, InvalidDataError(0)
	}
	start := len(dst)
	src := plaintext
	n := len(src)
	var padInPlace bool
	if c.pad != nil {
		n = padding.PaddedSize(n, stdaes.BlockSize, c.pad)
		padInPlace = n != 0
		if !padInPlace {
			if validateIV {
				src = slices.Clip(src)
			}
			var err error
			src, err = c.pad.Pad(src, stdaes.BlockSize)
			if err != nil {
				return dst, err
			}
			n = len(src)
		}
	}
	if c.mode < ModeCBC || c.mode > ModeOFB {
		return dst, ErrUnknownMode
	}
	if (c.mode == ModeCBC || c.mode == ModeECB || c.mode == ModeIGE) && n&blockMask != 0 {
		return dst, InvalidDataError(n)
	}
	if n <= cap(dst)-start {
		out := dst[start : start+n]
		if validateIV && anyOverlap(out, iv) ||
			inexactOverlap(out, plaintext) ||
			c.pad != nil && !padInPlace && inexactOverlap(out, src) {
			panic("aes: invalid buffer overlap")
		}
	}
	if padInPlace {
		var err error
		dst, err = padding.Append(dst, src, stdaes.BlockSize, c.pad)
		if err != nil {
			return dst, err
		}
		src = dst[start:]
	} else {
		dst = appendSpace(dst, n)
	}
	out := dst[start:]
	switch c.mode {
	case ModeCBC:
		encryptCBC(c.block, out, src, iv[:stdaes.BlockSize])
	case ModeCFB:
		encryptCFB(c.block, out, src, iv[:stdaes.BlockSize])
	case ModeCTR:
		aesinternal.CryptCTR(c.block, out, src, iv[:stdaes.BlockSize])
	case ModeECB:
		encryptECB(c.block, out, src)
	case ModeIGE:
		aesinternal.NewIGEEncrypter(c.block, iv).CryptBlocks(out, src)
	case ModeOFB:
		cryptOFB(c.block, out, src, iv[:stdaes.BlockSize])
	}
	return dst, nil
}

// Decrypt decrypts ciphertext with the default IV passed to [New] and returns
// the plaintext.
func (c *Cipher) Decrypt(ciphertext []byte) ([]byte, error) {
	return c.DecryptTo(nil, ciphertext)
}

// DecryptTo appends the decryption of ciphertext to dst and returns the
// extended buffer.
// It uses the default IV passed to [New]; use [Cipher.DecryptToWithIV] when the
// corresponding encryption supplied a per-message IV.
// The appended output may overlap ciphertext exactly, as in
// [Cipher.DecryptTo] with buf[:0] and buf.
// [Cipher.DecryptTo] panics for any other overlap between the appended output and
// ciphertext.
// If unpadding fails, [Cipher.DecryptTo] clears the appended plaintext and returns the
// unchanged prefix of dst with the padding error.
func (c *Cipher) DecryptTo(dst, ciphertext []byte) ([]byte, error) {
	return c.decryptTo(dst, ciphertext, c.iv[:], false)
}

// DecryptToWithIV appends the decryption of ciphertext to dst using iv without
// changing the default IV stored in c.
// It reuses c's expanded key and follows the destination, overlap, padding,
// and error rules of [Cipher.DecryptTo].
// The IV must match the IV used for encryption and must be 16 bytes, or
// [IGEIVSize] bytes for [ModeIGE].
// [ModeECB] requires an empty IV.
// The appended output must not overlap iv.
// [Cipher.DecryptToWithIV] does not retain or modify the IV.
func (c *Cipher) DecryptToWithIV(dst, ciphertext, iv []byte) ([]byte, error) {
	return c.decryptTo(dst, ciphertext, iv, true)
}

func (c *Cipher) decryptTo(dst, ciphertext, iv []byte, validateIV bool) ([]byte, error) {
	if validateIV {
		if err := c.validateIV(iv); err != nil {
			return dst, err
		}
	}
	if len(ciphertext) == 0 {
		return dst, InvalidCiphertextError(0)
	}
	n := len(ciphertext)
	if c.mode < ModeCBC || c.mode > ModeOFB {
		return dst, ErrUnknownMode
	}
	if (c.mode == ModeCBC || c.mode == ModeECB || c.mode == ModeIGE) && n&blockMask != 0 {
		return dst, InvalidCiphertextError(n)
	}
	original := dst
	start := len(dst)
	dst = appendSpace(dst, n)
	out := dst[start:]
	if validateIV && anyOverlap(out, iv) || inexactOverlap(out, ciphertext) {
		panic("aes: invalid buffer overlap")
	}
	switch c.mode {
	case ModeCBC:
		decryptCBC(c, out, ciphertext, iv[:stdaes.BlockSize])
	case ModeCFB:
		decryptCFB(c.block, out, ciphertext, iv[:stdaes.BlockSize])
	case ModeCTR:
		if n > aesinternal.ShortCTRLimit {
			cipher.NewCTR(c.block, iv[:stdaes.BlockSize]).XORKeyStream(out, ciphertext)
		} else {
			aesinternal.CryptCTR(c.block, out, ciphertext, iv[:stdaes.BlockSize])
		}
	case ModeECB:
		decryptECB(c.block, out, ciphertext)
	case ModeIGE:
		aesinternal.NewIGEDecrypter(c.block, iv).CryptBlocks(out, ciphertext)
	case ModeOFB:
		cryptOFB(c.block, out, ciphertext, iv[:stdaes.BlockSize])
	}
	if c.pad == nil {
		return dst, nil
	}
	plaintext, err := c.pad.Unpad(out, stdaes.BlockSize)
	if err != nil {
		clear(out)
		return original, err
	}
	return append(dst[:start], plaintext...), nil
}

func (c *Cipher) validateIV(iv []byte) error {
	switch c.mode {
	case ModeECB:
		if len(iv) != 0 {
			return ErrUnexpectedIV
		}
	case ModeIGE:
		if len(iv) != IGEIVSize {
			return IgeIvSizeError(len(iv))
		}
	case ModeCBC, ModeCFB, ModeCTR, ModeOFB:
		if len(iv) != stdaes.BlockSize {
			return IvSizeError(len(iv))
		}
	default:
		return ErrUnknownMode
	}
	return nil
}

func appendSpace(dst []byte, n int) []byte {
	if n <= cap(dst)-len(dst) {
		return dst[:len(dst)+n]
	}
	return append(dst, make([]byte, n)...)
}

func inexactOverlap(x, y []byte) bool {
	return !exactOverlap(x, y) && anyOverlap(x, y)
}

func anyOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 {
		return false
	}
	var (
		x0 = uintptr(unsafe.Pointer(unsafe.SliceData(x)))
		y0 = uintptr(unsafe.Pointer(unsafe.SliceData(y)))
	)
	return x0 < y0+uintptr(len(y)) && y0 < x0+uintptr(len(x))
}

func exactOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 && unsafe.SliceData(x) == unsafe.SliceData(y)
}
