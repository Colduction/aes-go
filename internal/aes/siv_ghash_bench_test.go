package aes

import "testing"

func BenchmarkGHASHSIVSeal1KReuse(b *testing.B) {
	s, err := NewGHASHSIV(make([]byte, 16))
	if err != nil {
		b.Fatal(err)
	}
	aad := make([]byte, 16)
	plaintext := make([]byte, 1024)
	dst := make([]byte, 0, sivBlockSize+len(plaintext))

	b.SetBytes(int64(len(plaintext)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		sivBenchOutput = s.Seal(dst[:0], nil, aad, plaintext)
	}
}
