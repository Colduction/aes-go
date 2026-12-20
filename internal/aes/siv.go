// Package aes provides internal AES cipher-mode primitives.
package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"unsafe"
)

// ErrSIVOpen is returned when SIV decryption fails authentication.
var ErrSIVOpen = errors.New("siv: authentication failed")

const sivBlockSize = aes.BlockSize

var zeroBlock [sivBlockSize]byte

// SIV implements AES-SIV authenticated encryption with a pluggable PRF.
// Use [NewSIV] for AES-CMAC-SIV or [NewGHASHSIV] for GHASH-SIV.
// A [SIV] must not be copied after first use. After setup, [SIV.Seal]
// and [SIV.Open] are safe for concurrent use.
type SIV struct {
	cmac    *cmacPRF
	ghash   *ghashPRF
	ctr     cipher.Block
	scratch sync.Pool
}

// BindAdditionalData authenticates the supplied components before all
// per-message associated data in [SIV.Seal] and [SIV.Open]. It updates
// the initial S2V state without retaining the input, including empty
// components in the order given. Call only during setup, before sharing
// the cipher or using it for encryption or decryption.
func (s *SIV) BindAdditionalData(data [][]byte) {
	var state *[sivBlockSize]byte
	if s.cmac != nil {
		state = &s.cmac.initial
	} else {
		state = &s.ghash.h
	}
	for _, component := range data {
		d := *state
		dblBlock(&d)
		if s.cmac != nil {
			s.cmac.cmac(component, state)
		} else {
			ghashComputeOne(&s.ghash.productTable, component, state)
		}
		XORBlock(state[:], d[:], state[:])
	}
}

func dblBlock(b *[sivBlockSize]byte) {
	hi := binary.BigEndian.Uint64(b[:])
	lo := binary.BigEndian.Uint64(b[8:])
	binary.BigEndian.PutUint64(b[:], hi<<1|lo>>63)
	binary.BigEndian.PutUint64(b[8:], lo<<1^((hi>>63)*0x87))
}

func anyOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 &&
		uintptr(unsafe.Pointer(&x[0])) <= uintptr(unsafe.Pointer(&y[len(y)-1])) &&
		uintptr(unsafe.Pointer(&y[0])) <= uintptr(unsafe.Pointer(&x[len(x)-1]))
}

func inexactOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 && &x[0] != &y[0] && anyOverlap(x, y)
}

// Seal appends the 16-byte tag and encrypted plaintext to dst.
// The output may overlap plaintext exactly. It panics if the overlap
// is partial, if output overlaps associated data, or if the size overflows.
func (s *SIV) Seal(dst []byte, fixedAAD [][]byte, aad, plaintext []byte) []byte {
	if len(plaintext) > math.MaxInt-len(dst)-sivBlockSize {
		panic("siv: message too large")
	}

	start := len(dst)
	n := sivBlockSize + len(plaintext)
	if cap(dst)-start >= n {
		dst = dst[:start+n]
	} else {
		dst = append(dst, make([]byte, n)...)
	}
	out := dst[start:]
	if inexactOverlap(out, plaintext) || anyOverlap(out, aad) {
		panic("siv: invalid buffer overlap")
	}
	for _, data := range fixedAAD {
		if anyOverlap(out, data) {
			panic("siv: invalid buffer overlap")
		}
	}

	if anyOverlap(out, plaintext) {
		copy(out[sivBlockSize:], plaintext)
		plaintext = out[sivBlockSize:]
	}
	tag := (*[sivBlockSize]byte)(out[:sivBlockSize])
	if s.cmac != nil {
		s.cmac.s2v(fixedAAD, aad, plaintext, tag)
	} else {
		s.ghash.s2v(fixedAAD, aad, plaintext, tag)
	}

	if len(plaintext) > 0 {
		original := *tag
		s.crypt(out[sivBlockSize:], plaintext, tag)
		*tag = original
	}
	return dst
}

func (s *SIV) crypt(dst, src []byte, counter *[sivBlockSize]byte) {
	counter[8] &^= 0x80
	counter[12] &^= 0x80
	if len(src) < sivBlockSize && shortCTR(len(src)) {
		s.ctr.Encrypt(counter[:], counter[:])
		subtle.XORBytes(dst, src, counter[:])
		return
	}
	CryptCTR(s.ctr, dst, src, counter[:])
}

// Open authenticates ciphertext and appends its plaintext to dst.
// It clears any unauthenticated plaintext it wrote and returns nil and
// [ErrSIVOpen] on failure. The output may overlap ciphertext exactly.
// It panics on partial overlap or if the output overlaps associated data.
func (s *SIV) Open(dst []byte, fixedAAD [][]byte, aad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < sivBlockSize {
		return nil, ErrSIVOpen
	}

	body := ciphertext[sivBlockSize:]
	if len(dst) > math.MaxInt-len(body) {
		return nil, ErrSIVOpen
	}
	start := len(dst)
	if cap(dst)-start >= len(body) {
		dst = dst[:start+len(body)]
	} else {
		dst = append(dst, make([]byte, len(body))...)
	}
	out := dst[start:]
	if inexactOverlap(out, ciphertext) || anyOverlap(out, aad) {
		panic("siv: invalid buffer overlap")
	}
	for _, data := range fixedAAD {
		if anyOverlap(out, data) {
			panic("siv: invalid buffer overlap")
		}
	}

	expected, _ := s.scratch.Get().(*[sivBlockSize]byte)
	if expected == nil {
		expected = new([sivBlockSize]byte)
	}
	tag := [sivBlockSize]byte(ciphertext)
	if len(body) != 0 {
		*expected = tag
		if anyOverlap(out, ciphertext) {
			copy(out, body)
			body = out
		}
		s.crypt(out, body, expected)
	}

	if s.cmac != nil {
		s.cmac.s2v(fixedAAD, aad, out, expected)
	} else {
		s.ghash.s2v(fixedAAD, aad, out, expected)
	}
	ok := subtle.ConstantTimeCompare(tag[:], expected[:])
	clear(expected[:])
	s.scratch.Put(expected)
	if ok != 1 {
		clear(out)
		return nil, ErrSIVOpen
	}
	return dst, nil
}
