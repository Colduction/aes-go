package aes

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

type ghashFieldElem struct{ low, high uint64 }

type ghashProductTable [8]ghashFieldElem

func ghashFieldDouble(x *ghashFieldElem) (d ghashFieldElem) {
	d.high = x.high>>1 | x.low<<63
	d.low = x.low>>1 ^ (uint64(0)-(x.high&1))&0xe100000000000000
	return
}

func ghashInitTable(pt *ghashProductTable, h ghashFieldElem) {
	pt[0] = h
	for i := 1; i < len(pt); i++ {
		pt[i] = ghashFieldDouble(&pt[i-1])
	}
}

func ghashMul(pt *ghashProductTable, y *ghashFieldElem) {
	var z ghashFieldElem
	for i := range 2 {
		word := y.high
		if i == 1 {
			word = y.low
		}
		for j := 0; j < 64; j += 8 {
			msw := z.high & 0xff
			z.high >>= 8
			z.high |= z.low << 56
			z.low >>= 8
			z.low ^= msw<<56 ^ msw<<55 ^ msw<<54 ^ msw<<49

			nibble := word & 0xf
			m0 := uint64(0) - (nibble & 1)
			m1 := uint64(0) - ((nibble >> 1) & 1)
			m2 := uint64(0) - ((nibble >> 2) & 1)
			m3 := uint64(0) - (nibble >> 3)
			z.low ^= pt[7].low&m0 ^ pt[6].low&m1 ^ pt[5].low&m2 ^ pt[4].low&m3
			z.high ^= pt[7].high&m0 ^ pt[6].high&m1 ^ pt[5].high&m2 ^ pt[4].high&m3

			nibble = (word >> 4) & 0xf
			m0 = uint64(0) - (nibble & 1)
			m1 = uint64(0) - ((nibble >> 1) & 1)
			m2 = uint64(0) - ((nibble >> 2) & 1)
			m3 = uint64(0) - (nibble >> 3)
			z.low ^= pt[3].low&m0 ^ pt[2].low&m1 ^ pt[1].low&m2 ^ pt[0].low&m3
			z.high ^= pt[3].high&m0 ^ pt[2].high&m1 ^ pt[1].high&m2 ^ pt[0].high&m3
			word >>= 8
		}
	}
	*y = z
}

func ghashBlocksGeneric(pt *ghashProductTable, y *ghashFieldElem, blocks []byte, polyval bool) {
	for len(blocks) >= sivBlockSize {
		if polyval {
			y.low ^= binary.LittleEndian.Uint64(blocks[8:])
			y.high ^= binary.LittleEndian.Uint64(blocks)
		} else {
			y.low ^= binary.BigEndian.Uint64(blocks)
			y.high ^= binary.BigEndian.Uint64(blocks[8:])
		}
		ghashMul(pt, y)
		blocks = blocks[sivBlockSize:]
	}
}

func ghashUpdate(pt *ghashProductTable, y *ghashFieldElem, data []byte, polyval bool) {
	full := len(data) - len(data)%sivBlockSize
	if full > 0 {
		ghashBlocks(pt, y, data[:full], polyval)
	}
	if full != len(data) {
		var tail [sivBlockSize]byte
		copy(tail[:], data[full:])
		ghashBlocks(pt, y, tail[:], polyval)
	}
}

func ghashComputeWithTail(pt *ghashProductTable, prefix []byte, tail *[sivBlockSize]byte, out *[sivBlockSize]byte) {
	var y ghashFieldElem
	full := len(prefix) - len(prefix)%sivBlockSize
	if full > 0 {
		ghashBlocks(pt, &y, prefix[:full], false)
	}
	if full == len(prefix) {
		ghashBlocks(pt, &y, tail[:], false)
	} else {
		var final [2 * sivBlockSize]byte
		n := copy(final[:], prefix[full:])
		copy(final[n:], tail[:])
		ghashBlocks(pt, &y, final[:], false)
	}
	binary.BigEndian.PutUint64(out[:], y.low)
	binary.BigEndian.PutUint64(out[8:], y.high)
}

func ghashComputeOne(pt *ghashProductTable, data []byte, out *[sivBlockSize]byte) {
	var y ghashFieldElem
	ghashUpdate(pt, &y, data, false)
	binary.BigEndian.PutUint64(out[:], y.low)
	binary.BigEndian.PutUint64(out[8:], y.high)
}

type ghashPRF struct {
	productTable ghashProductTable
	h            [sivBlockSize]byte
}

// NewGHASHSIV creates a GHASH-SIV cipher with one 16-, 24-, or 32-byte key
// for GHASH and AES-CTR. The initial accumulator is the encryption of a
// zero block. GHASH follows [NIST SP 800-38D, Algorithms 1 and 2].
// The portable implementation uses fixed table addresses. On amd64 with
// PCLMULQDQ and SSSE3 or arm64 with PMULL, supported builds use
// carry-less multiplication in the reflected representation used by Go's AES-GCM.
// The purego build tag selects the portable implementation.
//
// [NIST SP 800-38D, Algorithms 1 and 2]: https://doi.org/10.6028/NIST.SP.800-38D
func NewGHASHSIV(key []byte) (*SIV, error) {
	n := len(key)
	if n != 16 && n != 24 && n != 32 {
		return nil, errors.New("siv: GHASH key must be 16, 24, or 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	p := &ghashPRF{}
	block.Encrypt(p.h[:], zeroBlock[:])
	ghashInitTable(&p.productTable, ghashFieldElem{
		low:  binary.BigEndian.Uint64(p.h[:]),
		high: binary.BigEndian.Uint64(p.h[8:]),
	})
	return &SIV{ghash: p, ctr: block}, nil
}

func (p *ghashPRF) s2v(fixedAAD [][]byte, aad, plaintext []byte, out *[sivBlockSize]byte) {
	d := p.h

	for _, data := range fixedAAD {
		ghashComputeOne(&p.productTable, data, out)
		dblBlock(&d)
		subtle.XORBytes(d[:], d[:], out[:])
	}
	if len(aad) != 0 {
		ghashComputeOne(&p.productTable, aad, out)
		dblBlock(&d)
		subtle.XORBytes(d[:], d[:], out[:])
	}

	n := len(plaintext)
	if n >= sivBlockSize {
		copy(out[:], plaintext[n-sivBlockSize:])
		subtle.XORBytes(out[:], out[:], d[:])
		ghashComputeWithTail(&p.productTable, plaintext[:n-sivBlockSize], out, out)
	} else {
		dblBlock(&d)
		clear(out[:])
		copy(out[:], plaintext)
		out[n] = 0x80
		subtle.XORBytes(out[:], out[:], d[:])
		ghashComputeOne(&p.productTable, out[:], out)
	}
}

func polyvalCompute(h *[sivBlockSize]byte, inputs ...[]byte) (out [sivBlockSize]byte) {
	reversed := ghashFieldElem{
		low:  binary.LittleEndian.Uint64(h[8:]),
		high: binary.LittleEndian.Uint64(h[:]),
	}
	var pt ghashProductTable
	ghashInitTable(&pt, ghashFieldDouble(&reversed))
	var y ghashFieldElem
	for _, input := range inputs {
		ghashUpdate(&pt, &y, input, true)
	}
	binary.LittleEndian.PutUint64(out[:], y.high)
	binary.LittleEndian.PutUint64(out[8:], y.low)
	return out
}
