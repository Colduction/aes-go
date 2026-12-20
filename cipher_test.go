package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"crypto/rand"
	"strconv"
	"testing"

	"github.com/colduction/aes-go/padding"
)

func BenchmarkPaddedCBC(b *testing.B) {
	key := make([]byte, KeySize256)
	if _, err := rand.Read(key); err != nil {
		b.Fatal(err)
	}
	c, err := New(ModeCBC, key, make([]byte, stdaes.BlockSize), padding.PKCS7)
	if err != nil {
		b.Fatal(err)
	}
	for _, size := range []int{47, 1024, 16383, 1 << 20} {
		src := make([]byte, size)
		if _, readErr := rand.Read(src); readErr != nil {
			b.Fatal(readErr)
		}
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			dst := make([]byte, 0, size+stdaes.BlockSize)
			iv := make([]byte, stdaes.BlockSize)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, readErr := rand.Read(iv); readErr != nil {
					b.Fatal(readErr)
				}
				ciphertext, encErr := c.EncryptToWithIV(dst, src, iv)
				if encErr != nil {
					b.Fatal(encErr)
				}
				out, decErr := c.DecryptToWithIV(ciphertext[:0], ciphertext, iv)
				if decErr != nil || !bytes.Equal(out, src) {
					b.Fatal("CBC round trip failed", decErr)
				}
			}
		})
	}
	b.Run("Parallel", func(b *testing.B) {
		const size = 64 << 10
		src := bytes.Repeat([]byte("record16record16"), size/16)
		b.SetBytes(size)
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			dst := make([]byte, 0, size+stdaes.BlockSize)
			iv := make([]byte, stdaes.BlockSize)
			for pb.Next() {
				if _, readErr := rand.Read(iv); readErr != nil {
					b.Error(readErr)
					return
				}
				ciphertext, encErr := c.EncryptToWithIV(dst, src, iv)
				if encErr != nil {
					b.Error(encErr)
					return
				}
				out, decErr := c.DecryptToWithIV(ciphertext[:0], ciphertext, iv)
				if decErr != nil || !bytes.Equal(out, src) {
					b.Error("CBC round trip failed", decErr)
					return
				}
			}
		})
	})
}

func TestCipherPaddedBuffers(t *testing.T) {
	key := []byte("0123456789abcdef")
	prefix := []byte("record:")
	schemes := []padding.Padding{padding.PKCS7, padding.PKCS5, padding.X923, padding.ISO10126, padding.Bit, padding.ISO7816, padding.TBC, padding.Zero, padding.Padme, padding.PowerOfTwo}
	for _, tc := range classicModeTests() {
		for _, scheme := range schemes {
			t.Run(tc.name+"/"+scheme.String(), func(t *testing.T) {
				c, err := New(tc.mode, key, tc.iv, scheme)
				if err != nil {
					t.Fatal(err)
				}
				for _, size := range []int{15, 16, 17, 1024} {
					msg := bytes.Repeat([]byte{byte(size%255 + 1)}, size)
					padded, padErr := scheme.Pad(msg, stdaes.BlockSize)
					if padErr != nil {
						t.Fatal(padErr)
					}
					for _, inPlace := range []bool{false, true} {
						buf := bytes.Repeat([]byte{0xa5}, len(prefix)+len(padded))
						copy(buf, prefix)
						src := bytes.Clone(msg)
						if inPlace {
							src = buf[len(prefix) : len(prefix)+size]
							copy(src, msg)
						}
						sealed, encErr := c.EncryptToWithIV(buf[:len(prefix)], src, tc.iv)
						if encErr != nil || len(sealed) != len(buf) || &sealed[0] != &buf[0] || !bytes.HasPrefix(sealed, prefix) {
							t.Fatalf("EncryptToWithIV(%d, inPlace=%t) failed to reuse the prefixed buffer: %v", size, inPlace, encErr)
						}
						if !inPlace && !bytes.Equal(src, msg) {
							t.Fatal("encryption changed disjoint plaintext")
						}
						body := sealed[len(prefix):]
						if scheme != padding.ISO10126 || len(padded)-size == 1 {
							want := referenceEncrypt(t, tc.mode, key, tc.iv, padded)
							if !bytes.Equal(body, want) {
								t.Fatalf("ciphertext = %x, want %x", body, want)
							}
						}
						got, decErr := c.DecryptToWithIV(sealed[:len(prefix)], body, tc.iv)
						if decErr != nil || !bytes.Equal(got, append(bytes.Clone(prefix), msg...)) {
							t.Fatalf("DecryptToWithIV(%d, inPlace=%t) = (%x, %v)", size, inPlace, got, decErr)
						}
					}
				}
			})
		}
	}
}

func TestAppendCustomPadding(t *testing.T) {
	dst := make([]byte, 1, 8)
	dst[0] = 0xab
	src := []byte{1, 2, 3}
	got, err := padding.Append(dst, src, stdaes.BlockSize, markerPadding{})
	if err != nil || !bytes.Equal(got, []byte{0xab, 0xa5, 1, 2, 3, 0x5a}) {
		t.Fatalf("Append with marker padding = (%x, %v)", got, err)
	}
	got, err = padding.Append(dst, src, stdaes.BlockSize, failingPadding{})
	if err != errTestPadding || len(got) != len(dst) || &got[0] != &dst[0] || got[0] != 0xab {
		t.Fatalf("Append with failing padding = (%x, %v)", got, err)
	}
}

func TestCipherPaddingOverlapsIV(t *testing.T) {
	iv := testIV(stdaes.BlockSize)
	c, err := New(ModeCBC, make([]byte, KeySize128), iv, padding.PKCS7)
	if err != nil {
		t.Fatal(err)
	}
	buf := bytes.Repeat([]byte{0xa5}, 2*stdaes.BlockSize)
	copy(buf[stdaes.BlockSize:], iv)
	before := bytes.Clone(buf)
	mustPanic(t, func() {
		_, _ = c.EncryptToWithIV(buf[:0], make([]byte, stdaes.BlockSize), buf[stdaes.BlockSize:])
	})
	if !bytes.Equal(buf, before) {
		t.Fatal("output changed before detecting IV overlap with the padding block")
	}
}

func TestCipherPaddedCBCAllocations(t *testing.T) {
	iv := testIV(stdaes.BlockSize)
	c, err := New(ModeCBC, make([]byte, KeySize128), iv, padding.PKCS7)
	if err != nil {
		t.Fatal(err)
	}
	src := make([]byte, 1000)
	dst := make([]byte, 0, len(src)+stdaes.BlockSize-len(src)%stdaes.BlockSize)
	allocs := testing.AllocsPerRun(100, func() {
		out, encErr := c.EncryptToWithIV(dst, src, iv)
		if encErr != nil || len(out) != cap(dst) {
			t.Fatalf("EncryptToWithIV returned %d bytes, error %v", len(out), encErr)
		}
	})
	if allocs != 0 {
		t.Fatalf("padded CBC encryption allocated %g times per call, want zero", allocs)
	}
}

func TestCipherConcurrentPaddedRecords(t *testing.T) {
	key := make([]byte, KeySize256)
	c, err := New(ModeCBC, key, make([]byte, stdaes.BlockSize), padding.PKCS7)
	if err != nil {
		t.Fatal(err)
	}
	for worker := range 4 {
		t.Run(strconv.Itoa(worker), func(t *testing.T) {
			t.Parallel()
			const maxSize = 1 << 20
			src := make([]byte, maxSize)
			if _, readErr := rand.Read(src); readErr != nil {
				t.Fatal(readErr)
			}
			dst := make([]byte, 0, maxSize+stdaes.BlockSize)
			iv := make([]byte, stdaes.BlockSize)
			for _, size := range []int{31, 4096, 16383, maxSize, 65537, 1} {
				if _, readErr := rand.Read(iv); readErr != nil {
					t.Fatal(readErr)
				}
				n := stdaes.BlockSize - size%stdaes.BlockSize
				padded := append(bytes.Clone(src[:size]), bytes.Repeat([]byte{byte(n)}, n)...)
				want := referenceEncrypt(t, ModeCBC, key, iv, padded)
				sealed, encErr := c.EncryptToWithIV(dst, src[:size], iv)
				if encErr != nil || !bytes.Equal(sealed, want) {
					t.Fatalf("CBC encryption mismatch at %d bytes: %v", size, encErr)
				}
				got, decErr := c.DecryptToWithIV(sealed[:0], sealed, iv)
				if decErr != nil || !bytes.Equal(got, padded[:size]) {
					t.Fatalf("CBC decryption mismatch at %d bytes: %v", size, decErr)
				}
			}
		})
	}
}

func FuzzCipherRecords(f *testing.F) {
	for _, size := range []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4095, 4096, 4097} {
		f.Add(bytes.Repeat([]byte{byte(size)}, size), uint8(size), true)
		f.Add(bytes.Repeat([]byte{0xff}, size), uint8(size), false)
	}
	f.Fuzz(func(t *testing.T, data []byte, seed byte, pad bool) {
		if len(data) > 64<<10 {
			return
		}
		mode := ModeCBC + Mode(seed%6)
		iv := testIV(stdaes.BlockSize)
		switch mode {
		case ModeECB:
			iv = nil
		case ModeIGE:
			iv = testIV(IGEIVSize)
		case ModeCTR:
			for i := 8; i < len(iv); i++ {
				iv[i] = 0xff
			}
		}
		key := bytes.Repeat([]byte{seed}, 16+8*int(seed/6%3))
		var p padding.Padding
		if pad {
			p = padding.PKCS7
		}
		c, err := New(mode, key, iv, p)
		if err != nil {
			t.Fatal(err)
		}
		prefix := []byte{0x13, 0x37}
		buf := bytes.Repeat([]byte{0xab}, len(prefix)+len(data)+16)
		copy(buf, prefix)
		src := buf[len(prefix) : len(prefix)+len(data)]
		copy(src, data)
		got, err := c.EncryptToWithIV(buf[:len(prefix)], src, iv)
		if len(data) == 0 || !pad && (mode == ModeCBC || mode == ModeECB || mode == ModeIGE) && len(data)%16 != 0 {
			if err != InvalidDataError(len(data)) || !bytes.Equal(got, prefix) {
				t.Fatalf("invalid length returned %x, %v", got, err)
			}
			return
		}
		if err != nil || !bytes.HasPrefix(got, prefix) {
			t.Fatal("encrypt", err)
		}
		input := data
		if pad {
			count := 16 - len(data)%16
			input = append(bytes.Clone(data), bytes.Repeat([]byte{byte(count)}, count)...)
		}
		if !bytes.Equal(got[len(prefix):], referenceEncrypt(t, mode, key, iv, input)) {
			t.Fatal("ciphertext mismatch")
		}
		plain, err := c.DecryptToWithIV(got[:len(prefix)], got[len(prefix):], iv)
		if err != nil || !bytes.Equal(plain, append(bytes.Clone(prefix), data...)) {
			t.Fatal("in-place round trip", err)
		}
	})
}

func TestCipherCTRBoundaries(t *testing.T) {
	key := testIV(KeySize256)
	iv := bytes.Repeat([]byte{0xff}, stdaes.BlockSize)
	c, err := New(ModeCTR, key, iv, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{63, 64, 65, 127, 128, 129, 1024, 16384} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			src := testIV(size)
			want := referenceEncrypt(t, ModeCTR, key, iv, src)
			prefix := []byte{0xa1, 0x13}
			for _, capacity := range []int{0, size - 1, size} {
				dst := make([]byte, len(prefix), len(prefix)+capacity)
				copy(dst, prefix)
				got, encErr := c.EncryptToWithIV(dst, src, iv)
				if encErr != nil || !bytes.Equal(got[:len(prefix)], prefix) || !bytes.Equal(got[len(prefix):], want) {
					t.Fatalf("output with %d spare bytes: %v", capacity, encErr)
				}
			}
			buf := bytes.Clone(src)
			mustPanic(t, func() { _, _ = c.EncryptToWithIV(buf[:0], src, buf[len(buf)-16:]) })
			if !bytes.Equal(buf, src) {
				t.Fatal("IV overlap changed buffer")
			}
			overlap := append(buf, 1)
			mustPanic(t, func() { _, _ = c.EncryptTo(overlap[:0], overlap[1:]) })
			mustPanic(t, func() { _, _ = c.EncryptTo(overlap[1:1], overlap[:size]) })
		})
	}
}
