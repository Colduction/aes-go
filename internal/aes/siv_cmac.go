package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

type cmacPRF struct {
	mac     cipher.Block
	k1      [sivBlockSize]byte
	k2      [sivBlockSize]byte
	initial [sivBlockSize]byte
}

// NewSIV creates an AES-CMAC-SIV cipher from a 32, 48, or 64-byte key.
// It returns an error for any other key length. The first half of the
// key drives CMAC and the second drives CTR. The initial S2V state is
// the CMAC of one zero block, as specified in [RFC 5297, section 2.4].
// CMAC uses the subkeys in [RFC 4493, section 2.3].
//
// [RFC 5297, section 2.4]: https://www.rfc-editor.org/rfc/rfc5297#section-2.4
// [RFC 4493, section 2.3]: https://www.rfc-editor.org/rfc/rfc4493#section-2.3
func NewSIV(key []byte) (*SIV, error) {
	n := len(key)
	if n != 32 && n != 48 && n != 64 {
		return nil, errors.New("siv: CMAC key must be 32, 48, or 64 bytes")
	}
	half := n / 2
	mac, err := aes.NewCipher(key[:half])
	if err != nil {
		return nil, err
	}
	ctr, err := aes.NewCipher(key[half:])
	if err != nil {
		return nil, err
	}
	p := &cmacPRF{mac: mac}
	p.deriveSubkeys()
	p.mac.Encrypt(p.initial[:], p.k1[:])
	return &SIV{cmac: p, ctr: ctr}, nil
}

func (p *cmacPRF) deriveSubkeys() {
	p.mac.Encrypt(p.k1[:], zeroBlock[:])
	dblBlock(&p.k1)
	p.k2 = p.k1
	dblBlock(&p.k2)
}

func (p *cmacPRF) chain(msg []byte, out *[sivBlockSize]byte) []byte {
	clear(out[:])
	for len(msg) >= sivBlockSize {
		subtle.XORBytes(out[:], out[:], msg[:sivBlockSize])
		p.mac.Encrypt(out[:], out[:])
		msg = msg[sivBlockSize:]
	}
	return msg
}

func (p *cmacPRF) cmac(msg []byte, out *[sivBlockSize]byte) {
	if len(msg) == sivBlockSize {
		XORBlock(out[:], msg, p.k1[:])
		p.mac.Encrypt(out[:], out[:])
		return
	}
	if len(msg) != 0 && len(msg)%sivBlockSize == 0 {
		n := len(msg) - sivBlockSize
		p.chain(msg[:n], out)
		XORBlock(out[:], out[:], msg[n:])
		XORBlock(out[:], out[:], p.k1[:])
	} else {
		last := p.chain(msg, out)
		subtle.XORBytes(out[:], out[:len(last)], last)
		out[len(last)] ^= 0x80
		XORBlock(out[:], out[:], p.k2[:])
	}
	p.mac.Encrypt(out[:], out[:])
}

func (p *cmacPRF) cmacWithTail(prefix []byte, tail, out *[sivBlockSize]byte) {
	last := p.chain(prefix, out)
	n := len(last)
	if n == 0 {
		XORBlock(out[:], out[:], tail[:])
		XORBlock(out[:], out[:], p.k1[:])
	} else {
		subtle.XORBytes(out[:], out[:n], last)
		subtle.XORBytes(out[n:], out[n:], tail[:sivBlockSize-n])
		p.mac.Encrypt(out[:], out[:])
		subtle.XORBytes(out[:], out[:n], tail[sivBlockSize-n:])
		out[n] ^= 0x80
		XORBlock(out[:], out[:], p.k2[:])
	}
	p.mac.Encrypt(out[:], out[:])
}

func (p *cmacPRF) s2v(fixedAAD [][]byte, aad, plaintext []byte, out *[sivBlockSize]byte) {
	d := p.initial
	for _, data := range fixedAAD {
		p.cmac(data, out)
		dblBlock(&d)
		XORBlock(d[:], d[:], out[:])
	}
	if len(aad) != 0 {
		p.cmac(aad, out)
		dblBlock(&d)
		XORBlock(d[:], d[:], out[:])
	}
	n := len(plaintext)
	if n >= sivBlockSize {
		prefix := n - sivBlockSize
		XORBlock(d[:], d[:], plaintext[prefix:])
		p.cmacWithTail(plaintext[:prefix], &d, out)
		return
	}
	dblBlock(&d)
	clear(out[:])
	copy(out[:], plaintext)
	out[n] = 0x80
	XORBlock(out[:], out[:], d[:])
	XORBlock(out[:], out[:], p.k1[:])
	p.mac.Encrypt(out[:], out[:])
}
