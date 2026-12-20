package aes

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"testing"
)

func TestAESGCMSIVRFC8452(t *testing.T) {
	key, _ := hex.DecodeString("01000000000000000000000000000000")
	nonce, _ := hex.DecodeString("030000000000000000000000")
	plaintext, _ := hex.DecodeString("0100000000000000")
	want, _ := hex.DecodeString("b5d839330ac7b786578782fff6013b815b287c22493a364c")

	aead, err := NewAESGCMSIV(key)
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, nonce, plaintext, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal() = %x, want %x", got, want)
	}
	opened, err := aead.Open(nil, nonce, got, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("Open() = %x, want %x", opened, plaintext)
	}
}

func TestAESGCMSIVReuseAndInPlace(t *testing.T) {
	key := make([]byte, AESGCMSIVKeySize128)
	nonce := make([]byte, AESGCMSIVNonceSize)
	plaintext := []byte("reusable buffer")
	aad := []byte("metadata")

	aead, err := NewAESGCMSIV(key, nonce, aad)
	if err != nil {
		t.Fatal(err)
	}
	want, err := aead.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, len(plaintext), len(plaintext)+aead.Overhead())
	copy(buf, plaintext)
	sealed := aead.Seal(buf[:0], nonce, buf, aad)
	if !bytes.Equal(sealed, want) {
		t.Fatalf("in-place Seal() = %x, want %x", sealed, want)
	}
	opened, err := aead.Open(sealed[:0], nonce, sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("in-place Open() = %q, want %q", opened, plaintext)
	}

	legacyOpened, err := aead.Decrypt(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacyOpened, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", legacyOpened, plaintext)
	}
}

func TestSIVReuseAndInPlace(t *testing.T) {
	plaintext := []byte("reusable deterministic plaintext")
	fixedAAD := []byte("fixed metadata")
	aad := []byte("per-message metadata")

	for _, tc := range []struct {
		new  func([]byte, ...[]byte) (AEADCipher, error)
		name string
		key  []byte
	}{
		{name: "CMAC", key: make([]byte, SIVKeySize128), new: NewSIV},
		{name: "GHASH", key: make([]byte, GHASHSIVKeySize128), new: NewGHASHSIV},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aead, err := tc.new(tc.key, fixedAAD)
			if err != nil {
				t.Fatal(err)
			}
			want := aead.Seal(nil, nil, plaintext, aad)

			prefix := []byte("prefix:")
			dst := make([]byte, len(prefix), len(prefix)+len(want))
			copy(dst, prefix)
			sealed := aead.Seal(dst, nil, plaintext, aad)
			if !bytes.Equal(sealed[:len(prefix)], prefix) ||
				!bytes.Equal(sealed[len(prefix):], want) {
				t.Fatalf("Seal did not append into caller buffer: %x", sealed)
			}

			inPlace := make([]byte, len(plaintext), len(want))
			copy(inPlace, plaintext)
			sealed = aead.Seal(inPlace[:0], nil, inPlace, aad)
			if !bytes.Equal(sealed, want) {
				t.Fatalf("in-place Seal() = %x, want %x", sealed, want)
			}
			opened, err := aead.Open(sealed[:0], nil, sealed, aad)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(opened, plaintext) {
				t.Fatalf("in-place Open() = %q, want %q", opened, plaintext)
			}

			legacyWant := aead.Seal(nil, nil, plaintext, nil)
			legacy, err := aead.Encrypt(plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(legacy, legacyWant) {
				t.Fatalf("Encrypt() = %x, want %x", legacy, legacyWant)
			}
			legacyOpened, err := aead.Decrypt(legacy)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(legacyOpened, plaintext) {
				t.Fatalf("Decrypt() = %q, want %q", legacyOpened, plaintext)
			}
		})
	}
}

func FuzzAEAD(f *testing.F) {
	for _, size := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4095, 4096, 4097} {
		f.Add(bytes.Repeat([]byte{byte(size)}, size), []byte("metadata"), uint8(size))
	}
	f.Fuzz(func(t *testing.T, msg, aad []byte, seed byte) {
		if len(msg) > 65536 || len(aad) > 4096 {
			return
		}
		key := bytes.Repeat([]byte{seed}, 16+16*int(seed%2))
		nonce := bytes.Repeat([]byte{seed}, AESGCMSIVNonceSize)
		var c AEADCipher
		var err error
		switch seed / 2 % 4 {
		case 0:
			c, err = NewGCMWithTagSize(key, nonce, nil, 12+int(seed/8%5))
		case 1:
			c, err = NewAESGCMSIV(key)
		case 2:
			c, err = NewSIV(append(key, key...), aad)
		case 3:
			c, err = NewGHASHSIV(key, aad)
		}
		if err != nil {
			t.Fatal(err)
		}
		nonce = nonce[:c.NonceSize()]
		prefix := []byte{0x12, 0x34}
		dst := make([]byte, len(prefix)+len(msg), len(prefix)+len(msg)+c.Overhead())
		copy(dst, prefix)
		copy(dst[len(prefix):], msg)
		sealed := c.Seal(dst[:len(prefix)], nonce, dst[len(prefix):], aad)
		if !bytes.HasPrefix(sealed, prefix) || len(sealed) != cap(dst) {
			t.Fatal("unexpected record framing")
		}
		body := sealed[len(prefix):]
		broken := bytes.Clone(body)
		broken[int(seed)%len(body)] ^= 1
		if got, badErr := c.Open(broken[:0], nonce, broken, aad); badErr == nil || got != nil {
			t.Fatal("accepted modified record")
		}
		if got, badErr := c.Open(nil, nonce, body, append(bytes.Clone(aad), 1)); badErr == nil || got != nil {
			t.Fatal("accepted modified associated data")
		}
		if got, badErr := c.Open(nil, nonce, body[:c.Overhead()-1], aad); badErr == nil || got != nil {
			t.Fatal("accepted truncated tag")
		}
		out, err := c.Open(sealed[:len(prefix)], nonce, body, aad)
		if err != nil || !bytes.Equal(out, append(bytes.Clone(prefix), msg...)) {
			t.Fatal("in-place round trip", err)
		}
	})
}

func BenchmarkFixedAAD(b *testing.B) {
	for _, scheme := range []string{"SIV", "GHASH"} {
		var c AEADCipher
		var err error
		key := make([]byte, 32)
		fixed := bytes.Repeat([]byte("metadata"), 128)
		if scheme == "SIV" {
			c, err = NewSIV(key, fixed, nil)
		} else {
			c, err = NewGHASHSIV(key, fixed, nil)
		}
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range []int{16, 1024, 65536} {
			b.Run(scheme+"/"+strconv.Itoa(size), func(b *testing.B) {
				src := make([]byte, size)
				dst := make([]byte, 0, size+c.Overhead())
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					out := c.Seal(dst, nil, src, nil)
					if len(out) != cap(dst) {
						b.Fatal(len(out))
					}
				}
			})
		}
	}
}

func TestAEADOverlap(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, AESGCMSIVNonceSize)
	gcm, err := NewGCM(key, nonce, nil)
	if err != nil {
		t.Fatal(err)
	}
	gcmsiv, err := NewAESGCMSIV(key)
	if err != nil {
		t.Fatal(err)
	}
	siv, err := NewSIV(key)
	if err != nil {
		t.Fatal(err)
	}
	ghash, err := NewGHASHSIV(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []AEADCipher{gcm, gcmsiv, siv, ghash} {
		n := nonce[:c.NonceSize()]
		buf := make([]byte, 64)
		mustPanic(t, func() { c.Seal(buf[1:1], n, buf[:32], nil) })
		mustPanic(t, func() { c.Seal(buf[:0], n, buf[48:], buf[1:4]) })
		mustPanic(t, func() { c.Seal(nil, append(bytes.Clone(n), 0), buf, nil) })
		mustPanic(t, func() { _, _ = c.Open(buf[1:1], n, buf[:48], nil) })
		mustPanic(t, func() { _, _ = c.Open(buf[:0], n, buf[24:], buf[1:4]) })
	}
}

func TestFixedAADOwnership(t *testing.T) {
	for _, newCipher := range []func([]byte, ...[]byte) (AEADCipher, error){NewSIV, NewGHASHSIV} {
		fixed := bytes.Repeat([]byte{0x42}, 1025)
		c, err := newCipher(make([]byte, 32), fixed, nil)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("record")
		want := c.Seal(nil, nil, msg, nil)
		clear(fixed)
		got, err := c.Encrypt(msg)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("retained associated data", err)
		}
	}
}
