package aes

import (
	"bytes"
	stdaes "crypto/aes"
	"strconv"
	"testing"
)

// TestFeedbackTails checks partial and complete feedback blocks against the
// bytewise reference for NIST SP 800-38A sections 6.3 and 6.4.
func TestFeedbackTails(t *testing.T) {
	key := []byte("0123456789abcdef")
	iv := testIV(stdaes.BlockSize)
	for _, mode := range []Mode{ModeCFB, ModeOFB} {
		c, err := New(mode, key, iv, nil)
		if err != nil {
			t.Fatal(err)
		}
		for n := 1; n <= 5*stdaes.BlockSize; n++ {
			src := testIV(n)
			want := referenceEncrypt(t, mode, key, iv, src)
			for _, inPlace := range []bool{false, true} {
				buf := make([]byte, n+2)
				dst := buf[1:1]
				input := src
				if inPlace {
					input = append(dst, src...)
				}
				got, encErr := c.EncryptToWithIV(dst, input, iv)
				if encErr != nil || !bytes.Equal(got, want) {
					t.Fatalf("mode %d, %d bytes, inPlace=%t encryption mismatch: %v", mode, n, inPlace, encErr)
				}
				if !inPlace {
					got = want
				}
				out, decErr := c.DecryptToWithIV(dst, got, iv)
				if decErr != nil || !bytes.Equal(out, src) || buf[0] != 0 || buf[n+1] != 0 {
					t.Fatalf("mode %d, %d bytes, inPlace=%t decryption mismatch: %v", mode, n, inPlace, decErr)
				}
			}
		}
	}
}

// TestFeedbackAllocations checks that a reusable output with at least one
// full block provides all temporary storage needed for a partial final block.
func TestFeedbackAllocations(t *testing.T) {
	iv := testIV(stdaes.BlockSize)
	for _, mode := range []Mode{ModeCFB, ModeOFB} {
		c, err := New(mode, make([]byte, KeySize128), iv, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{16, 17, 1023} {
			buf := make([]byte, n)
			allocs := testing.AllocsPerRun(100, func() {
				if _, encErr := c.EncryptTo(buf[:0], buf); encErr != nil {
					t.Fatal(encErr)
				}
				if _, decErr := c.DecryptTo(buf[:0], buf); decErr != nil {
					t.Fatal(decErr)
				}
			})
			if allocs != 0 {
				t.Fatalf("mode %d, %d bytes: %g allocations per round trip, want zero", mode, n, allocs)
			}
		}
	}
}

// BenchmarkFeedbackInPlace measures exact overlap with full and partial blocks.
func BenchmarkFeedbackInPlace(b *testing.B) {
	for _, tc := range classicModeTests() {
		if tc.mode != ModeCFB && tc.mode != ModeOFB {
			continue
		}
		c, err := New(tc.mode, make([]byte, KeySize128), tc.iv, nil)
		if err != nil {
			b.Fatal(err)
		}
		for _, n := range []int{31, 1024, 16383} {
			b.Run(tc.name+"/"+strconv.Itoa(n), func(b *testing.B) {
				buf := make([]byte, n)
				b.ReportAllocs()
				b.SetBytes(int64(n))
				for b.Loop() {
					if _, encErr := c.EncryptTo(buf[:0], buf); encErr != nil {
						b.Fatal(encErr)
					}
				}
			})
		}
	}
}
