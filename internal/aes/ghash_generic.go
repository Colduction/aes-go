//go:build (!amd64 && !arm64) || purego

package aes

func ghashBlocks(pt *ghashProductTable, y *ghashFieldElem, blocks []byte, polyval bool) {
	ghashBlocksGeneric(pt, y, blocks, polyval)
}
