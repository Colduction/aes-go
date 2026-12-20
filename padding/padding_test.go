package padding_test

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/colduction/aes-go/padding"
)

const (
	_ = padding.Bit
	_ = padding.ISO10126
	_ = padding.ISO7816
	_ = padding.PKCS5
	_ = padding.PKCS7
	_ = padding.TBC
	_ = padding.X923
	_ = padding.Zero
	_ = padding.Padme
	_ = padding.PowerOfTwo
)

var schemes = []padding.Padding{
	padding.PKCS7, padding.PKCS5, padding.X923, padding.Bit,
	padding.ISO7816, padding.TBC, padding.Zero, padding.ISO10126,
	padding.Padme, padding.PowerOfTwo,
}

func TestOverheadSize(t *testing.T) {
	for k := 1; k <= 256; k++ {
		for n := range 2*k + 1 {
			if got, want := padding.OverheadSize(n, k), k-n%k; got != want {
				t.Fatalf("OverheadSize(%d,%d)=%d, want %d", n, k, got, want)
			}
		}
	}
	if padding.OverheadSize(-1, 16) != 0 || padding.OverheadSize(1, 0) != 0 {
		t.Fatal("invalid padding length")
	}
	for _, p := range schemes {
		if padding.PaddedSize(math.MaxInt, 16, p) != 0 || padding.PaddedSize(0, 16, p) != 0 {
			t.Fatal(p, "accepted invalid size")
		}
	}
}

func TestBucketSizes(t *testing.T) {
	for n, want := range map[int]int{1: 2, 7: 8, 8: 10, 9: 10, 10: 12, 15: 16, 16: 18, 255: 256, 256: 272, 1023: 1024, 1024: 1088, 65536: 67584, 1048576: 1081344} {
		if got := padding.PaddedSize(n, 1, padding.Padme); got != want {
			t.Fatalf("Padme(%d)=%d, want %d", n, got, want)
		}
	}
	for _, p := range []padding.Padding{padding.Padme, padding.PowerOfTwo} {
		for n := 1; n <= 1<<17; n++ {
			size := padding.PaddedSize(n, 16, p)
			if size <= n || size%16 != 0 || size != referenceSize(n, 16, p) {
				t.Fatalf("%s(%d)=%d", p, n, size)
			}
		}
		data, err := p.Pad([]byte{0x80}, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.Unpad(append(data, make([]byte, 16)...), 16); !errors.Is(err, padding.InvalidDataError(32)) {
			t.Fatalf("%s accepted a larger bucket", p)
		}
	}
}

func referenceSize(n, k int, p padding.Padding) int {
	if p != padding.Padme && p != padding.PowerOfTwo {
		return n + k - n%k
	}
	size := 1
	var exponent int
	for size*2 <= n+1 {
		size *= 2
		exponent++
	}
	if p == padding.Padme {
		for exponent > 0 {
			size /= 2
			exponent /= 2
		}
	}
	step := max(k, size)
	return (n/step + 1) * step
}

func TestPadding(t *testing.T) {
	for _, p := range schemes {
		t.Run(p.String(), func(t *testing.T) {
			for _, k := range []int{1, 2, 3, 7, 8, 15, 16, 17, 24, 32, 127, 128, 255, 256, 512} {
				for n := 1; n <= 2*k; n++ {
					src := bytes.Repeat([]byte{byte(n)}, n)
					checkPadding(t, p, src, k)
				}
			}
		})
	}
}

func checkPadding(t *testing.T, p padding.Padding, src []byte, k int) {
	t.Helper()
	n := len(src)
	input := bytes.Clone(src)
	out, err := p.Pad(input, k)
	counted := p == padding.PKCS7 || p == padding.PKCS5 || p == padding.X923 || p == padding.ISO10126
	bucket := p == padding.Padme || p == padding.PowerOfTwo
	if n == 0 || k <= 0 || counted && k > 255 || bucket && k&(k-1) != 0 {
		var want error = padding.BlockSizeError(k)
		if n == 0 {
			want = padding.InvalidDataError(0)
		}
		if !errors.Is(err, want) || out != nil || padding.PaddedSize(n, k, p) != 0 {
			t.Fatalf("%s Pad(%d,%d) error=%v, want %v", p, n, k, err, want)
		}
		prefix := []byte{1, 2}
		if got, appendErr := padding.Append(prefix, src, k, p); !errors.Is(appendErr, want) || !bytes.Equal(got, prefix) {
			t.Fatalf("%s Append error=%v, want %v", p, appendErr, want)
		}
		return
	}
	size := referenceSize(n, k, p)
	if err != nil || len(out) != size || padding.PaddedSize(n, k, p) != size || !bytes.HasPrefix(out, src) || !bytes.Equal(input, src) || &out[0] == &input[0] {
		t.Fatalf("%s Pad(%d,%d) returned %d bytes, %v", p, n, k, len(out), err)
	}
	for i, v := range out[n:] {
		var want byte
		switch p {
		case padding.PKCS7, padding.PKCS5:
			want = byte(size - n)
		case padding.X923, padding.ISO10126:
			if i == size-n-1 {
				want = byte(size - n)
			} else if p == padding.ISO10126 {
				continue
			}
		case padding.Bit, padding.ISO7816, padding.Padme, padding.PowerOfTwo:
			if i == 0 {
				want = 0x80
			}
		case padding.TBC:
			if src[n-1]%2 == 0 {
				want = 0xff
			}
		}
		if v != want {
			t.Fatalf("%s Pad(%d,%d) tail[%d]=%x, want %x", p, n, k, i, v, want)
		}
	}
	buf := bytes.Repeat([]byte{0xa5}, size+2)
	copy(buf[1:], src)
	got, appendErr := padding.Append(buf[:1], buf[1:n+1], k, p)
	if appendErr != nil || len(got) != size+1 || &got[0] != &buf[0] || got[0] != 0xa5 || buf[size+1] != 0xa5 || p != padding.ISO10126 && !bytes.Equal(got[1:], out) {
		t.Fatalf("%s Append(%d,%d) mismatch: %v", p, n, k, appendErr)
	}
	want := src
	if p == padding.Zero {
		want = bytes.TrimRight(src, "\x00")
	}
	for _, data := range [][]byte{out, got[1:]} {
		plain, unpadErr := p.Unpad(data, k)
		if unpadErr != nil || !bytes.Equal(plain, want) || len(plain) > 0 && &plain[0] != &data[0] {
			t.Fatalf("%s Unpad(%d,%d) mismatch: %v", p, n, k, unpadErr)
		}
	}
}

func TestUnpadTwoByteSuffix(t *testing.T) {
	for _, p := range schemes {
		t.Run(p.String(), func(t *testing.T) {
			var b [16]byte
			b[0], b[13] = 0x42, 0x80
			for pair := range 1 << 16 {
				b[14], b[15] = byte(pair>>8), byte(pair)
				want, wantErr := referenceUnpad(b[:], len(b), p)
				got, err := p.Unpad(b[:], len(b))
				if !errors.Is(err, wantErr) || !bytes.Equal(got, want) || err != nil && got != nil {
					t.Fatalf("suffix %04x returned (%x, %v), want (%x, %v)", pair, got, err, want, wantErr)
				}
			}
		})
	}
}

func TestCountValidation(t *testing.T) {
	for _, p := range []padding.Padding{padding.PKCS7, padding.PKCS5, padding.X923, padding.ISO10126} {
		for _, k := range []int{8, 16, 24, 255} {
			data := make([]byte, 2*k)
			for n := range 256 {
				clear(data)
				if p == padding.PKCS7 || p == padding.PKCS5 {
					for i := range data {
						data[i] = byte(n)
					}
				}
				data[len(data)-1] = byte(n)
				out, err := p.Unpad(data, k)
				if n == 0 || n > k {
					if !errors.Is(err, padding.InvalidDataError(len(data))) || out != nil {
						t.Fatalf("%s accepted count %d for size %d", p, n, k)
					}
					continue
				}
				if err != nil || len(out) != len(data)-n {
					t.Fatalf("%s rejected count %d for size %d", p, n, k)
				}
				if p == padding.ISO10126 {
					continue
				}
				for i := 1; i < n; i++ {
					data[len(data)-1-i] ^= 1
					if _, badErr := p.Unpad(data, k); badErr == nil {
						t.Fatalf("%s ignored padding byte %d of %d", p, i, n)
					}
					data[len(data)-1-i] ^= 1
				}
			}
		}
	}
}

func FuzzPadding(f *testing.F) {
	for _, k := range []int{-1, 0, 1, 8, 15, 16, 24, 255, 256, 512} {
		f.Add([]byte{}, k)
		f.Add([]byte{0, 0x80, 0xff, 0}, k)
		f.Add(bytes.Repeat([]byte{0x41}, 1024), k)
	}
	f.Fuzz(func(t *testing.T, data []byte, k int) {
		if len(data) > 65536 || k > 4096 {
			return
		}
		for _, p := range schemes {
			checkPadding(t, p, data, k)
		}
	})
}

func TestAppend(t *testing.T) {
	for _, p := range schemes {
		src := bytes.Repeat([]byte{0x42}, 1024)
		size := padding.PaddedSize(len(src), 16, p)
		for _, prefix := range [][]byte{nil, []byte("header")} {
			got, err := padding.Append(prefix, src, 16, p)
			if err != nil || len(got) != size+len(prefix) || !bytes.HasPrefix(got, prefix) {
				t.Fatalf("%s grow: %v", p, err)
			}
			msg, unpadErr := p.Unpad(got[len(prefix):], 16)
			if unpadErr != nil || !bytes.Equal(msg, src) {
				t.Fatalf("%s grow round trip: %v", p, unpadErr)
			}
		}
		buf := make([]byte, size+1)
		for _, offset := range []int{0, 1} {
			copy(buf[offset:], src)
			start := 1 - offset
			got, err := padding.Append(buf[start:start], buf[offset:offset+len(src)], 16, p)
			if err != nil || !bytes.HasPrefix(got, src) {
				t.Fatalf("%s overlap: %v", p, err)
			}
		}
		if allocs := testing.AllocsPerRun(100, func() {
			got, err := padding.Append(buf[:0], src, 16, p)
			if err != nil || len(got) != size {
				t.Fatal(p, err)
			}
		}); allocs != 0 {
			t.Fatalf("%s allocated %g times per call", p, allocs)
		}
	}
}

func TestErrors(t *testing.T) {
	if padding.InvalidDataError(0).Error() != "padding: empty data" ||
		padding.InvalidDataError(7).Error() != "padding: invalid data (not padded or not multiple of the block size) with size: 7" ||
		padding.BlockSizeError(-1).Error() != "padding: invalid block size: -1" {
		t.Fatal("unexpected error message")
	}
}

func FuzzUnpad(f *testing.F) {
	for _, k := range []int{-1, 0, 1, 8, 15, 16, 24, 255, 256, 512} {
		f.Add([]byte{}, k)
		f.Add([]byte{0xff}, k)
		f.Add(make([]byte, 32), k)
		f.Add(append([]byte{1, 0x80}, make([]byte, 30)...), k)
		f.Add(append([]byte{2}, bytes.Repeat([]byte{0xff}, 15)...), k)
		f.Add(bytes.Repeat([]byte{16}, 16), k)
	}
	f.Fuzz(func(t *testing.T, data []byte, k int) {
		if len(data) > 65536 {
			return
		}
		before := bytes.Clone(data)
		for _, p := range schemes {
			want, wantErr := referenceUnpad(data, k, p)
			got, err := p.Unpad(data, k)
			if !errors.Is(err, wantErr) || !bytes.Equal(got, want) || err != nil && got != nil || !bytes.Equal(data, before) {
				t.Fatalf("%s Unpad(%d,%d)=(%d,%v), want (%d,%v)", p, len(data), k, len(got), err, len(want), wantErr)
			}
		}
	})
}

func referenceUnpad(b []byte, k int, p padding.Padding) ([]byte, error) {
	n := len(b)
	bad := padding.InvalidDataError(n)
	if n == 0 {
		return nil, bad
	}
	bucket := p == padding.Padme || p == padding.PowerOfTwo
	counted := p == padding.PKCS7 || p == padding.PKCS5 || p == padding.X923 || p == padding.ISO10126
	if k <= 0 || counted && k > 255 || bucket && k&(k-1) != 0 {
		return nil, padding.BlockSizeError(k)
	}
	if n%k != 0 {
		return nil, bad
	}
	last := b[n-1]
	switch p {
	case padding.Zero:
		return bytes.TrimRight(b, "\x00"), nil
	case padding.Bit, padding.ISO7816, padding.Padme, padding.PowerOfTwo:
		i := len(bytes.TrimRight(b, "\x00")) - 1
		if i < 0 || b[i] != 0x80 || bucket && i == 0 || referenceSize(i, k, p) != n {
			return nil, bad
		}
		return b[:i], nil
	case padding.TBC:
		i := n
		for i > 0 && b[i-1] == last {
			i--
		}
		if i == 0 || n-i > k || last != 0 && last != 255 || last%2 == b[i-1]%2 {
			return nil, bad
		}
		return b[:i], nil
	default:
		if last == 0 || int(last) > k {
			return nil, bad
		}
		i := n - int(last)
		for _, v := range b[i : n-1] {
			if p == padding.X923 && v != 0 || p != padding.X923 && p != padding.ISO10126 && v != last {
				return nil, bad
			}
		}
		return b[:i], nil
	}
}

func BenchmarkAppend(b *testing.B) {
	for _, p := range schemes {
		b.Run(p.String(), func(b *testing.B) {
			for _, size := range []int{47, 1024, 65536, 1 << 20} {
				b.Run(strconv.Itoa(size), func(b *testing.B) {
					src := bytes.Repeat([]byte{0x42}, size)
					dst := make([]byte, 0, padding.PaddedSize(size, 16, p))
					b.SetBytes(int64(size))
					b.ReportAllocs()
					for b.Loop() {
						got, err := padding.Append(dst, src, 16, p)
						if err != nil || len(got) != cap(dst) {
							b.Fatal(len(got), err)
						}
					}
				})
			}
		})
	}
}

func BenchmarkInvalidCount(b *testing.B) {
	for _, p := range []padding.Padding{padding.PKCS7, padding.X923} {
		b.Run(p.String(), func(b *testing.B) {
			data, err := p.Pad(make([]byte, 1024), 16)
			if err != nil {
				b.Fatal(err)
			}
			data[1024] ^= 1
			b.ReportAllocs()
			for b.Loop() {
				if _, badErr := p.Unpad(data, 16); badErr == nil {
					b.Fatal("invalid padding accepted")
				}
			}
		})
	}
}

func BenchmarkPadding(b *testing.B) {
	for _, p := range schemes {
		b.Run(p.String(), func(b *testing.B) {
			for _, size := range []int{15, 1000, 1024, 65536} {
				src := bytes.Repeat([]byte{0x42}, size)
				padded, err := p.Pad(src, 16)
				if err != nil {
					b.Fatal(err)
				}
				b.Run("Pad/"+strconv.Itoa(size), func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(size))
					for b.Loop() {
						out, padErr := p.Pad(src, 16)
						if padErr != nil || len(out) != len(padded) {
							b.Fatal(len(out), padErr)
						}
					}
				})
				b.Run("Unpad/"+strconv.Itoa(size), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						out, unpadErr := p.Unpad(padded, 16)
						if unpadErr != nil || len(out) != size {
							b.Fatal(len(out), unpadErr)
						}
					}
				})
			}
		})
	}
}

func BenchmarkMixedUnpad(b *testing.B) {
	for _, p := range schemes {
		b.Run(p.String(), func(b *testing.B) {
			var records [256][]byte
			for i := range records {
				src := bytes.Repeat([]byte{byte(i%255 + 1)}, 32+((i*73)^(i>>3))%1024)
				padded, err := p.Pad(src, 16)
				if err != nil {
					b.Fatal(err)
				}
				records[i] = padded
			}
			b.ReportAllocs()
			var i int
			for b.Loop() {
				if _, err := p.Unpad(records[i%len(records)], 16); err != nil {
					b.Fatal(err)
				}
				i++
			}
		})
	}
}

func BenchmarkZeroTail(b *testing.B) {
	for _, n := range []int{16, 4096, 1 << 20} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			src := make([]byte, n)
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				out, err := padding.Zero.Unpad(src, 16)
				if err != nil || len(out) != 0 {
					b.Fatal(len(out), err)
				}
			}
		})
	}
}
