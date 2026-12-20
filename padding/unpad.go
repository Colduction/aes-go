package padding

import (
	"encoding/binary"
	"math/bits"
)

// Unpad checks the count and all required fill bytes before returning a prefix.
// [ISO10126] permits arbitrary fill. A count of one contains no fill.
// Work varies with the padding. Authenticate before unpadding.
func (p counted) Unpad(b []byte, blockSize int) (out []byte, err error) {
	out, err = unpadCount(p, b, blockSize, unpadBlock)
	return
}

var countOnlyLimit = [1 << 8]byte{PKCS7: 1, PKCS5: 1, X923: 1, ISO10126: 16}

func unpadCount(p counted, b []byte, blockSize int, fallback func(counted, []byte, int) ([]byte, error)) (out []byte, err error) {
	if blockSize == 16 && len(b) > 0 && len(b)%16 == 0 {
		count := b[len(b)-1]
		if count-1 < countOnlyLimit[p] {
			return b[:len(b)-int(count)], nil
		}
	}
	out, err = fallback(p, b, blockSize)
	return
}

func unpadBlock(p counted, b []byte, blockSize int) ([]byte, error) {
	n := len(b)
	if n == 0 {
		return nil, InvalidDataError(0)
	}
	if blockSize == 16 {
		if n%16 != 0 {
			return nil, InvalidDataError(n)
		}
	} else {
		if blockSize <= 0 || blockSize > 255 {
			return nil, BlockSizeError(blockSize)
		}
		if n%blockSize != 0 {
			return nil, InvalidDataError(n)
		}
	}
	if p < PKCS7 || p > ISO10126 {
		return nil, BlockSizeError(blockSize)
	}
	count := int(b[n-1])
	if p == ISO10126 {
		if uint(count-1) >= uint(blockSize) {
			return nil, InvalidDataError(n)
		}
		return b[:n-count], nil
	}
	var c byte
	if p != X923 {
		c = byte(count)
	}
	if blockSize == 16 {
		word := uint64(c) * ones
		if !validTail(b[n-16:], count, word, word|uint64(count)<<56) {
			return nil, InvalidDataError(n)
		}
		return b[:n-count], nil
	}
	if count == 0 || count > blockSize {
		return nil, InvalidDataError(n)
	}
	var diff byte
	for _, v := range b[n-count : n-1] {
		diff |= v ^ c
	}
	if diff != 0 {
		return nil, InvalidDataError(n)
	}
	return b[:n-count], nil
}

// Unpad checks the marker and returns the original message prefix.
func (p marker) Unpad(b []byte, blockSize int) (out []byte, err error) {
	out, err = unpadMarker(b, blockSize, markerBlock)
	return
}

func unpadMarker(b []byte, blockSize int, fallback func([]byte, int) ([]byte, error)) (out []byte, err error) {
	if blockSize == 16 && len(b) > 0 && len(b)%16 == 0 && b[len(b)-1] == 0x80 {
		return b[:len(b)-1], nil
	}
	out, err = fallback(b, blockSize)
	return
}

func markerBlock(b []byte, blockSize int) ([]byte, error) {
	n := len(b)
	if n == 0 {
		return nil, InvalidDataError(0)
	}
	if blockSize <= 0 {
		return nil, BlockSizeError(blockSize)
	}
	if n%blockSize != 0 {
		return nil, InvalidDataError(n)
	}

	if blockSize == 16 {
		tail := b[n-16:]
		word := binary.BigEndian.Uint64(tail[8:])
		if word == 0 {
			word = binary.BigEndian.Uint64(tail)
			n -= 8
		}
		zeros := bits.TrailingZeros64(word)
		if zeros%8 != 7 {
			return nil, InvalidDataError(len(b))
		}
		return b[:n-1-zeros/8], nil
	}
	start := n - blockSize
	i := trim(b[start:], 0)
	if i == 0 || b[start+i-1] != 0x80 {
		return nil, InvalidDataError(n)
	}
	return b[:start+i-1], nil
}

// Unpad strips the trailing run. [Zero] also removes original trailing zeros.
func (p run) Unpad(b []byte, blockSize int) (out []byte, err error) {
	out, err = unpadRun(p, b, blockSize, runBlock)
	return
}

func unpadRun(p run, b []byte, blockSize int, fallback func(run, []byte, int) ([]byte, error)) (out []byte, err error) {
	if p == Zero && blockSize == 16 && len(b) >= 16 && len(b)%16 == 0 && binary.LittleEndian.Uint16(b[len(b)-2:])-1 < 255 {
		return b[:len(b)-1], nil
	}
	out, err = fallback(p, b, blockSize)
	return
}

func runBlock(p run, b []byte, blockSize int) ([]byte, error) {
	if p == TBC && blockSize == 16 && len(b) >= 16 && len(b)%16 == 0 {
		last := b[len(b)-1]
		if last+1 <= 1 && last&1 != b[len(b)-2]&1 {
			return b[:len(b)-1], nil
		}
	}
	n := len(b)
	if n == 0 {
		return nil, InvalidDataError(0)
	}
	if blockSize <= 0 {
		return nil, BlockSizeError(blockSize)
	}
	if n%blockSize != 0 {
		return nil, InvalidDataError(n)
	}
	if p == Zero {
		return b[:trim(b, 0)], nil
	}

	last := b[n-1]
	if last != 0 && last != 0xff {
		return nil, InvalidDataError(n)
	}

	i := n - blockSize + trim(b[n-blockSize:], last)
	if i == 0 || b[i-1]&1 == last&1 {
		return nil, InvalidDataError(n)
	}
	return b[:i], nil
}

// Unpad checks the marker and length policy before returning the prefix.
func (p bucket) Unpad(b []byte, blockSize int) ([]byte, error) {
	n := len(b)
	if n == 0 {
		return nil, InvalidDataError(0)
	}
	if blockSize <= 0 || blockSize&(blockSize-1) != 0 {
		return nil, BlockSizeError(blockSize)
	}

	i := trim(b, 0) - 1
	if i <= 0 || b[i] != 0x80 || p.size(i, blockSize) != n {
		return nil, InvalidDataError(n)
	}
	return b[:i], nil
}

func validTail(tail []byte, count int, lo, hi uint64) bool {
	first := binary.LittleEndian.Uint64(tail) ^ lo
	second := binary.LittleEndian.Uint64(tail[8:]) ^ hi
	first >>= uint(16-count) * 8
	second >>= uint(max(8-count, 0)) * 8
	return first|second == 0 && uint(count-1) < 16
}
