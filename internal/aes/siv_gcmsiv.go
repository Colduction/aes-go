package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"sync"
)

const (
	gcmsivNonceSize = 12
	gcmsivMaxData   = uint64(1) << 36
)

// GCMSIV implements reusable RFC 8452 AES-GCM-SIV authenticated encryption.
// A [GCMSIV] is safe for concurrent use and must not be copied after first use.
// POLYVAL uses the byte-reversal identity in [RFC 8452, Appendix A].
// Each input is padded independently to a whole number of 16-byte blocks.
//
// [RFC 8452, Appendix A]: https://www.rfc-editor.org/rfc/rfc8452#appendix-A
type GCMSIV struct {
	master  cipher.Block
	scratch sync.Pool
	keyLen  int
}

type gcmsivScratch struct {
	encryptionKey [32]byte
	authKey       [sivBlockSize]byte
	counter       [sivBlockSize]byte
	block         [sivBlockSize]byte
	sum           [sivBlockSize]byte
	tag           [sivBlockSize]byte
	nonce         [gcmsivNonceSize]byte
}

// NewGCMSIV creates a [GCMSIV] from a 16- or 32-byte master key.
func NewGCMSIV(masterKey []byte) (*GCMSIV, error) {
	switch len(masterKey) {
	case 16, 32:
	default:
		return nil, errors.New("siv: GCM-SIV master key must be 16 or 32 bytes")
	}
	master, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	return &GCMSIV{master: master, keyLen: len(masterKey)}, nil
}

func (g *GCMSIV) deriveKeys(nonce []byte, scratch *gcmsivScratch) cipher.Block {
	copy(scratch.counter[4:], nonce)
	for i := range 2 + g.keyLen/8 {
		binary.LittleEndian.PutUint32(scratch.counter[:4], uint32(i))
		g.master.Encrypt(scratch.block[:], scratch.counter[:])
		if i < 2 {
			copy(scratch.authKey[i*8:], scratch.block[:8])
		} else {
			copy(scratch.encryptionKey[(i-2)*8:], scratch.block[:8])
		}
	}
	encryption, err := aes.NewCipher(scratch.encryptionKey[:g.keyLen])
	clear(scratch.encryptionKey[:])
	if err != nil {
		panic(err)
	}
	return encryption
}

func gcmsivTag(block cipher.Block, scratch *gcmsivScratch, tag *[sivBlockSize]byte, nonce, aad, plaintext []byte) {
	binary.LittleEndian.PutUint64(scratch.counter[:8], uint64(len(aad))*8)
	binary.LittleEndian.PutUint64(scratch.counter[8:], uint64(len(plaintext))*8)
	scratch.sum = polyvalCompute(&scratch.authKey, aad, plaintext, scratch.counter[:])
	for i := range gcmsivNonceSize {
		scratch.sum[i] ^= nonce[i]
	}
	scratch.sum[sivBlockSize-1] &= 0x7f
	block.Encrypt(tag[:], scratch.sum[:])
}

func gcmsivCrypt(block cipher.Block, scratch *gcmsivScratch, tag *[sivBlockSize]byte, dst, src []byte) {
	scratch.counter = *tag
	scratch.counter[sivBlockSize-1] |= 0x80
	value := binary.LittleEndian.Uint32(scratch.counter[:4])
	for len(src) >= sivBlockSize {
		block.Encrypt(scratch.block[:], scratch.counter[:])
		XORBlock(dst, src, scratch.block[:])
		src, dst = src[sivBlockSize:], dst[sivBlockSize:]
		value++
		binary.LittleEndian.PutUint32(scratch.counter[:4], value)
	}
	if len(src) > 0 {
		block.Encrypt(scratch.block[:], scratch.counter[:])
		subtle.XORBytes(dst, src, scratch.block[:])
	}
}

// Seal appends ciphertext and its authentication tag to dst. The appended
// output may overlap plaintext exactly, but must not otherwise overlap
// plaintext or aad. [GCMSIV.Seal] panics if nonce is not 12 bytes or either input
// exceeds the RFC limit.
func (g *GCMSIV) Seal(dst, nonce, aad, plaintext []byte) []byte {
	if len(nonce) != gcmsivNonceSize {
		panic("siv: incorrect GCM-SIV nonce length")
	}
	if uint64(len(aad)) > gcmsivMaxData || uint64(len(plaintext)) > gcmsivMaxData ||
		len(plaintext) > math.MaxInt-len(dst)-sivBlockSize {
		panic("siv: GCM-SIV message too large")
	}

	start := len(dst)
	n := len(plaintext) + sivBlockSize
	if cap(dst)-start >= n {
		dst = dst[:start+n]
	} else {
		dst = append(dst, make([]byte, n)...)
	}
	out := dst[start:]
	if inexactOverlap(out, plaintext) || anyOverlap(out, aad) {
		panic("siv: invalid buffer overlap")
	}
	scratch, _ := g.scratch.Get().(*gcmsivScratch)
	if scratch == nil {
		scratch = new(gcmsivScratch)
	}
	block := g.deriveKeys(nonce, scratch)
	gcmsivTag(block, scratch, &scratch.tag, nonce, aad, plaintext)
	gcmsivCrypt(block, scratch, &scratch.tag, out[:len(plaintext)], plaintext)
	copy(out[len(plaintext):], scratch.tag[:])
	*scratch = gcmsivScratch{}
	g.scratch.Put(scratch)
	return dst
}

// Open authenticates ciphertext and appends its plaintext to dst. The appended
// output may overlap ciphertext exactly, but must not otherwise overlap
// ciphertext or aad. On authentication failure, [GCMSIV.Open] clears appended plaintext.
// [GCMSIV.Open] panics if nonce is not 12 bytes and returns [ErrSIVOpen] on failure.
func (g *GCMSIV) Open(dst, nonce, aad, ciphertext []byte) ([]byte, error) {
	if len(nonce) != gcmsivNonceSize {
		panic("siv: incorrect GCM-SIV nonce length")
	}
	if len(ciphertext) < sivBlockSize || uint64(len(aad)) > gcmsivMaxData ||
		uint64(len(ciphertext)) > gcmsivMaxData+sivBlockSize ||
		len(dst) > math.MaxInt-len(ciphertext)+sivBlockSize {
		return nil, ErrSIVOpen
	}

	body := ciphertext[:len(ciphertext)-sivBlockSize]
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
	scratch, _ := g.scratch.Get().(*gcmsivScratch)
	if scratch == nil {
		scratch = new(gcmsivScratch)
	}
	copy(scratch.nonce[:], nonce)
	copy(scratch.tag[:], ciphertext[len(body):])
	block := g.deriveKeys(scratch.nonce[:], scratch)
	gcmsivCrypt(block, scratch, &scratch.tag, out, body)
	expected := (*[sivBlockSize]byte)(scratch.encryptionKey[:sivBlockSize])
	gcmsivTag(block, scratch, expected, scratch.nonce[:], aad, out)
	ok := subtle.ConstantTimeCompare(scratch.tag[:], expected[:])
	*scratch = gcmsivScratch{}
	g.scratch.Put(scratch)
	if ok != 1 {
		clear(out)
		return nil, ErrSIVOpen
	}
	return dst, nil
}
