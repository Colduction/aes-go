// Package padding implements common block cipher padding schemes.
// Padding does not authenticate data. Authenticate ciphertext before
// decryption and unpadding.
//
// The built-in schemes require nonempty input and a positive block size.
// [PKCS7], [PKCS5], [X923] and [ISO10126] encode the padding count in one byte
// and accept block sizes up to 255 bytes.
// [Padme] and [PowerOfTwo] require power-of-two block sizes.
// Use [PaddedSize] to size reusable buffers for [Append].
// The constants are grouped by encoding. Use [Padding] for variables that
// select among count bytes, markers, repeated bytes and length buckets.
// The small common cases can inline into interface calls on Go 1.27.5.
// Larger validation and allocation paths are passed as fallbacks.
package padding

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
)

// Padding pads and unpads block cipher input.
type Padding interface {
	// Pad returns the padded message. Built-in schemes return an independent copy.
	Pad(b []byte, blockSize int) ([]byte, error)

	// String returns the scheme name.
	String() string

	// Unpad validates a block-aligned message and returns its unpadded form.
	// Built-in schemes return a subslice of the input.
	Unpad(b []byte, blockSize int) ([]byte, error)
}

type (
	// BlockSizeError is returned when a padding block size is invalid.
	BlockSizeError int

	// InvalidDataError is returned when padded data is malformed.
	InvalidDataError int

	counted uint8
	marker  bool
	run     bool
	bucket  bool
)

const (
	// PKCS7 repeats the padding count in every padding byte.
	PKCS7 counted = iota + 1

	// PKCS5 uses the [PKCS7] encoding with the supplied block size.
	PKCS5

	// X923 uses zero fill and a final count byte.
	X923

	// ISO10126 uses random fill and a final count byte.
	ISO10126

	// Bit appends a 0x80 marker followed by zero bytes.
	Bit marker = true

	// ISO7816 uses the same encoding as [Bit].
	ISO7816 marker = false

	// TBC repeats the complement of the last message bit.
	TBC run = true

	// Zero strips all trailing zeros on removal, including original message bytes.
	Zero run = false

	// Padme rounds the message plus a 0x80 marker up to a Padmé size and a
	// block boundary, then fills with zeros. It uses the length rule in
	// Nikitin et al. (2019), [Algorithm 1]. The marker and block alignment
	// are specific to this package. The block size must be a power of two.
	// The padded size still reveals a range of possible message lengths.
	//
	// [Algorithm 1]: https://petsymposium.org/popets/2019/popets-2019-0056.pdf#page=12
	Padme bucket = true

	// PowerOfTwo rounds the message plus a 0x80 marker up to the next power
	// of two, at least one block, then fills with zeros. It can double the
	// message size for aligned powers of two. The block size must be a power
	// of two. Both peers must agree on the scheme.
	PowerOfTwo bucket = false
)

// String returns the name of the padding scheme.
func (p counted) String() string {
	switch p {
	case PKCS7:
		return "PKCS7Padding"
	case PKCS5:
		return "PKCS5Padding"
	case X923:
		return "X923Padding"
	case ISO10126:
		return "ISO10126Padding"
	default:
		return "UnknownPadding"
	}
}

// String returns the name of the marker scheme.
func (p marker) String() string {
	if p == Bit {
		return "BitPadding"
	}
	return "ISO7816Padding"
}

// String returns the name of the repeated-byte scheme.
func (p run) String() string {
	if p == Zero {
		return "ZeroPadding"
	}
	return "TBCPadding"
}

// String returns the name of the length policy.
func (p bucket) String() string {
	if p == Padme {
		return "PadmePadding"
	}
	return "PowerOfTwoPadding"
}

// Error describes the invalid block size.
func (i BlockSizeError) Error() string {
	return fmt.Sprintf("padding: invalid block size: %d", int(i))
}

// Error describes the invalid input length.
func (i InvalidDataError) Error() string {
	if i == 0 {
		return "padding: empty data"
	}
	return fmt.Sprintf("padding: invalid data (not padded or not multiple of the block size) with size: %d", int(i))
}

// OverheadSize returns the number of padding bytes, including a full block
// for aligned input, as defined in [RFC 5652, section 6.3].
// Use [PaddedSize] for [Padme] and [PowerOfTwo], which may add multiple blocks.
// It returns zero for a negative length or a nonpositive block size.
//
// [RFC 5652, section 6.3]: https://www.rfc-editor.org/rfc/rfc5652#section-6.3
func OverheadSize(length, blockSize int) int {
	if length < 0 || blockSize <= 0 {
		return 0
	}
	return blockSize - remainder(length, blockSize)
}

// PaddedSize returns the total length in bytes after padding a nonempty
// message with a built-in scheme. It returns zero for invalid lengths,
// unsupported block sizes, integer overflow, or custom implementations.
func PaddedSize(length, blockSize int, p Padding) int {
	if length <= 0 || blockSize <= 0 {
		return 0
	}
	switch v := p.(type) {
	case counted:
		if v < PKCS7 || v > ISO10126 || blockSize > math.MaxUint8 {
			return 0
		}
	case marker, run:
	case bucket:
		return v.size(length, blockSize)
	default:
		return 0
	}
	n := blockSize - remainder(length, blockSize)
	if n > math.MaxInt-length {
		return 0
	}
	return length + n
}

func (p bucket) size(length, blockSize int) int {
	if blockSize <= 0 || blockSize&(blockSize-1) != 0 {
		return 0
	}
	exponent := bits.Len(uint(length)+1) - 1
	if p == Padme {
		exponent -= bits.Len(uint(exponent))
	}
	step := max(uint(blockSize), uint(1)<<exponent)
	size := (uint(length) | (step - 1)) + 1
	if size > math.MaxInt {
		return 0
	}
	return int(size)
}

// Append appends a padded copy of src to dst and returns the extended slice.
// With a built-in scheme, the output may overlap src and reuses dst when
// there is room for the entire result. For example, passing buf[:0] and
// buf pads in place when capacity permits.
// For other schemes, Append calls [Padding.Pad] and appends its result.
// The scheme must be non-nil. On error, Append returns the original dst.
func Append(dst, src []byte, blockSize int, p Padding) ([]byte, error) {
	size := PaddedSize(len(src), blockSize, p)
	if size == 0 {
		switch p.(type) {
		case counted, marker, run, bucket:
			if len(src) == 0 {
				return dst, InvalidDataError(0)
			}
			return dst, BlockSizeError(blockSize)
		}
		out, err := p.Pad(src, blockSize)
		if err != nil {
			return dst, err
		}
		return append(dst, out...), nil
	}
	start := len(dst)
	if size > math.MaxInt-start {
		return dst, BlockSizeError(blockSize)
	}
	var out []byte
	reuse := size <= cap(dst)-start
	if reuse {
		out = dst[:start+size]
		copy(out[start:], src)
	} else if start == 0 {
		out = make([]byte, size)
		copy(out, src)
	} else {
		out = make([]byte, start+size)
		copy(out, dst)
		copy(out[start:], src)
	}
	tail := out[start+len(src):]
	switch v := p.(type) {
	case counted:
		if v == PKCS7 || v == PKCS5 {
			fill(tail, byte(len(tail)))
		} else {
			if len(tail) > 1 {
				body := tail[:len(tail)-1]
				if v == ISO10126 {
					if _, err := rand.Read(body); err != nil {
						return dst, err
					}
				} else if reuse {
					clear(body)
				}
			}
			tail[len(tail)-1] = byte(len(tail))
		}
	case marker, bucket:
		tail[0] = 0x80
		if reuse {
			clear(tail[1:])
		}
	case run:
		if v == TBC {
			fill(tail, (out[start+len(src)-1]&1)-1)
		} else if reuse {
			clear(tail)
		}
	}
	return out, nil
}

// Pad returns an independently padded copy of the nonempty message.
func (p counted) Pad(b []byte, blockSize int) (out []byte, err error) {
	out, err = padX923(p, b, blockSize, padBlock)
	return
}

func padX923(p counted, b []byte, blockSize int, fallback func(counted, []byte, int) ([]byte, error)) (out []byte, err error) {
	if p == X923 && blockSize == 16 && len(b) >= 16 && len(b) <= math.MaxInt-16 {
		out = make([]byte, (len(b)&^15)+16)
		copy(out, b)
		out[len(out)-1] = byte(len(out) - len(b))
		return
	}
	out, err = fallback(p, b, blockSize)
	return
}

func padBlock(p counted, b []byte, blockSize int) ([]byte, error) {
	if blockSize == 16 && len(b) > 0 && len(b) <= math.MaxInt-16 && p >= PKCS7 && p <= ISO10126 {
		if len(b) == 15 {
			out := make([]byte, 16)
			copy(out[:15], b[:15])
			out[15] = 1
			return out, nil
		}
		n := 16 - len(b)%16
		out := make([]byte, len(b)+n)
		copy(out, b)
		if p == PKCS7 || p == PKCS5 {
			fill(out[len(b):], byte(n))
		} else {
			if p == ISO10126 && n > 1 {
				if _, err := rand.Read(out[len(b) : len(out)-1]); err != nil {
					return nil, err
				}
			}
			out[len(out)-1] = byte(n)
		}
		return out, nil
	}
	return Append(nil, b, blockSize, p)
}

// Pad returns a copy with a marker and zero fill.
func (p marker) Pad(b []byte, blockSize int) (out []byte, err error) {
	out, err = padMarker(p, b, blockSize, padMarkerBlock)
	return
}

func padMarker(p marker, b []byte, blockSize int, fallback func(marker, []byte, int) ([]byte, error)) (out []byte, err error) {
	if blockSize == 16 && len(b) >= 16 && len(b) <= math.MaxInt-16 {
		out = make([]byte, (len(b)&^15)+16)
		copy(out, b)
		out[len(b)] = 0x80
		return
	}
	out, err = fallback(p, b, blockSize)
	return
}

func padMarkerBlock(p marker, b []byte, blockSize int) ([]byte, error) {
	if blockSize == 16 && len(b) == 15 {
		out := make([]byte, 16)
		copy(out[:15], b[:15])
		out[15] = 0x80
		return out, nil
	}
	return Append(nil, b, blockSize, p)
}

// Pad returns a copy with a run of identical bytes.
func (p run) Pad(b []byte, blockSize int) (out []byte, err error) {
	out, err = padRun(p, b, blockSize, padRunBlock)
	return
}

func padRun(p run, b []byte, blockSize int, fallback func(run, []byte, int) ([]byte, error)) (out []byte, err error) {
	if blockSize == 16 && len(b) >= 16 && len(b) <= math.MaxInt-16 && p == Zero {
		out = make([]byte, (len(b)&^15)+16)
		copy(out, b)
		return
	}
	out, err = fallback(p, b, blockSize)
	return
}

func padRunBlock(p run, b []byte, blockSize int) ([]byte, error) {
	if blockSize != 16 || len(b) == 0 || len(b) > math.MaxInt-16 {
		return Append(nil, b, blockSize, p)
	}
	if len(b) == 15 {
		out := make([]byte, 16)
		copy(out[:15], b[:15])
		if p == TBC {
			out[15] = (b[14] & 1) - 1
		}
		return out, nil
	}
	out := make([]byte, (len(b)&^15)+16)
	copy(out, b)
	if p == TBC && b[len(b)-1]&1 == 0 {
		fill(out[len(b):], 255)
	}
	return out, nil
}

// Pad returns a copy padded to the smallest permitted bucket.
func (p bucket) Pad(b []byte, blockSize int) ([]byte, error) {
	return Append(nil, b, blockSize, p)
}

func remainder(n, blockSize int) int {
	if blockSize&(blockSize-1) == 0 {
		return n & (blockSize - 1)
	}
	return n % blockSize
}

const ones = 0x0101010101010101

func fill(b []byte, c byte) {
	if len(b) == 1 {
		b[0] = c
		return
	}
	if len(b) >= 8 {
		word := uint64(c) * ones
		for len(b) > 16 {
			binary.LittleEndian.PutUint64(b, word)
			b = b[8:]
		}
		binary.LittleEndian.PutUint64(b, word)
		binary.LittleEndian.PutUint64(b[len(b)-8:], word)
		return
	}
	for i := range b {
		b[i] = c
	}
}

func trim(b []byte, c byte) int {
	word := uint64(c) * ones
	i := len(b)
	for i >= 8 {
		diff := binary.BigEndian.Uint64(b[i-8:i]) ^ word
		if diff != 0 {
			return i - bits.TrailingZeros64(diff)/8
		}
		i -= 8
	}
	for i > 0 && b[i-1] == c {
		i--
	}
	return i
}
