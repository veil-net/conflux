package qr_test

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/veil-net/conflux/internal/qr"
)

// Independent ISO/IEC 18004 Table 9 specs for Error Correction Level M, versions 1–14.
type testVersionSpec struct {
	version    int
	totalCW    int
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
	byteCap    int
	remBits    int
	align      []int
}

var testSpecs = []testVersionSpec{
	{1, 26, 10, 1, 16, 0, 0, 14, 0, nil},
	{2, 44, 16, 1, 28, 0, 0, 26, 7, []int{6, 18}},
	{3, 70, 26, 1, 44, 0, 0, 42, 7, []int{6, 22}},
	{4, 100, 18, 2, 32, 0, 0, 62, 7, []int{6, 26}},
	{5, 134, 24, 2, 43, 0, 0, 84, 7, []int{6, 30}},
	{6, 172, 16, 4, 27, 0, 0, 106, 7, []int{6, 34}},
	{7, 196, 18, 4, 31, 0, 0, 122, 0, []int{6, 22, 38}},
	{8, 242, 22, 2, 38, 2, 39, 152, 0, []int{6, 24, 42}},
	{9, 292, 22, 3, 36, 2, 37, 180, 0, []int{6, 26, 46}},
	{10, 346, 26, 4, 43, 1, 44, 213, 0, []int{6, 28, 50}},
	{11, 404, 30, 1, 50, 4, 51, 251, 0, []int{6, 30, 54}},
	{12, 466, 22, 6, 36, 2, 37, 287, 0, []int{6, 32, 58}},
	{13, 532, 22, 8, 37, 1, 38, 331, 0, []int{6, 34, 62}},
	{14, 581, 24, 4, 40, 5, 41, 362, 3, []int{6, 26, 46, 66}},
}

// ISO/IEC 18004 Table C.1 format strings for EC level M (0b00), masks 0..7.
var tableC1M = [8]uint16{
	0x5412, 0x5125, 0x5E7C, 0x5B4B,
	0x45F9, 0x40CE, 0x4F97, 0x4AA0,
}

// ISO/IEC 18004 Table D.1 version information strings for versions 7..14.
var tableD1 = map[int]uint32{
	7:  0x07C94,
	8:  0x085BC,
	9:  0x09A99,
	10: 0x0A4D3,
	11: 0x0BBF6,
	12: 0x0C762,
	13: 0x0D847,
	14: 0x0E60D,
}

// Independent GF(256) tables with primitive polynomial 0x11D for syndrome checks.
var (
	tGFExp [512]byte
	tGFLog [256]byte
)

func init() {
	x := 1
	for i := range 255 {
		tGFExp[i] = byte(x)
		tGFLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		tGFExp[i] = tGFExp[i-255]
	}
}

func tGFMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return tGFExp[int(tGFLog[a])+int(tGFLog[b])]
}

// evalSyndrome evaluates codeword polynomial (highest degree first) at alpha^i.
func evalSyndrome(block []byte, i int) byte {
	root := tGFExp[i]
	var acc byte
	for _, b := range block {
		acc = tGFMul(acc, root) ^ b
	}
	return acc
}

func bch15Valid(bits uint16) bool {
	v := uint32(bits ^ 0x5412)
	rem := v
	for i := 4; i >= 0; i-- {
		if rem&(1<<uint(i+10)) != 0 {
			rem ^= 0x537 << uint(i)
		}
	}
	return rem == 0
}

func bch18Valid(bits uint32) bool {
	rem := bits
	for i := 5; i >= 0; i-- {
		if rem&(1<<uint(i+12)) != 0 {
			rem ^= 0x1F25 << uint(i)
		}
	}
	return rem == 0
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (y+x)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (y+x)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (y*x)%2+(y*x)%3 == 0
	case 6:
		return ((y*x)%2+(y*x)%3)%2 == 0
	case 7:
		return ((y+x)%2+(y*x)%3)%2 == 0
	default:
		panic(fmt.Sprintf("invalid mask %d", mask))
	}
}

func testPenalty(at func(x, y int) bool, size int) int {
	penalty := 0

	// N1: runs of 5+ same-color modules in rows and columns.
	for y := range size {
		runColor := at(0, y)
		runLen := 1
		for x := 1; x < size; x++ {
			c := at(x, y)
			if c == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += runLen - 2
				}
				runColor = c
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += runLen - 2
		}
	}
	for x := range size {
		runColor := at(x, 0)
		runLen := 1
		for y := 1; y < size; y++ {
			c := at(x, y)
			if c == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					penalty += runLen - 2
				}
				runColor = c
				runLen = 1
			}
		}
		if runLen >= 5 {
			penalty += runLen - 2
		}
	}

	// N2: 2x2 blocks of same color.
	for y := range size - 1 {
		for x := range size - 1 {
			c := at(x, y)
			if c == at(x+1, y) && c == at(x, y+1) && c == at(x+1, y+1) {
				penalty += 3
			}
		}
	}

	// N3: 1:1:3:1:1 finder-like pattern preceded or followed by 4 light modules.
	p1 := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	p2 := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	getPadded := func(x, y int) bool {
		if x < 0 || y < 0 || x >= size || y >= size {
			return false
		}
		return at(x, y)
	}
	for y := range size {
		for start := -4; start <= size-7; start++ {
			m1, m2 := true, true
			for k := range 11 {
				v := getPadded(start+k, y)
				if v != p1[k] {
					m1 = false
				}
				if v != p2[k] {
					m2 = false
				}
			}
			if m1 {
				penalty += 40
			}
			if m2 {
				penalty += 40
			}
		}
	}
	for x := range size {
		for start := -4; start <= size-7; start++ {
			m1, m2 := true, true
			for k := range 11 {
				v := getPadded(x, start+k)
				if v != p1[k] {
					m1 = false
				}
				if v != p2[k] {
					m2 = false
				}
			}
			if m1 {
				penalty += 40
			}
			if m2 {
				penalty += 40
			}
		}
	}

	// N4: dark module balance.
	dark := 0
	for y := range size {
		for x := range size {
			if at(x, y) {
				dark++
			}
		}
	}
	total := size * size
	diff := 2*dark - total
	if diff < 0 {
		diff = -diff
	}
	penalty += (diff * 10) / total * 10

	return penalty
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// decodeAndVerify independently validates every ISO/IEC 18004 structural rule,
// BCH codes, RS syndromes, mask optimality, and returns the decoded payload bytes
// and all unmasked interleaved codewords.
func decodeAndVerify(t *testing.T, c *qr.Code) (payload []byte, codewords []byte, mask int) {
	t.Helper()

	ver := c.Version()
	if ver < 1 || ver > 14 {
		t.Fatalf("version %d out of range [1,14]", ver)
	}
	spec := testSpecs[ver-1]
	size := 17 + 4*ver
	if c.Size() != size {
		t.Fatalf("V%d: Size() = %d, want %d", ver, c.Size(), size)
	}

	isFunc := make([][]bool, size)
	for y := range size {
		isFunc[y] = make([]bool, size)
	}

	// 1. Check 3 finder patterns (7x7) and 1-module light separators.
	finders := [3][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}}
	for _, f := range finders {
		fx, fy := f[0], f[1]
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := fx+dx, fy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				isFunc[y][x] = true
				var want bool
				if dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 {
					dist := max(absInt(dx-3), absInt(dy-3))
					want = dist != 2
				}
				if got := c.At(x, y); got != want {
					t.Fatalf("V%d: finder/sep (%d,%d) = %v, want %v", ver, x, y, got, want)
				}
			}
		}
	}

	// 2. Check timing patterns (row 6 and col 6).
	for i := 8; i < size-8; i++ {
		want := i%2 == 0
		if got := c.At(i, 6); got != want {
			t.Fatalf("V%d: timing row (%d,6) = %v, want %v", ver, i, got, want)
		}
		if got := c.At(6, i); got != want {
			t.Fatalf("V%d: timing col (6,%d) = %v, want %v", ver, i, got, want)
		}
	}
	for i := range size {
		isFunc[6][i] = true
		isFunc[i][6] = true
	}

	// 3. Check alignment patterns (skipping 3 finder corners).
	if len(spec.align) > 0 {
		last := spec.align[len(spec.align)-1]
		for _, cy := range spec.align {
			for _, cx := range spec.align {
				if (cx == 6 && cy == 6) || (cx == 6 && cy == last) || (cx == last && cy == 6) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						x, y := cx+dx, cy+dy
						isFunc[y][x] = true
						dist := max(absInt(dx), absInt(dy))
						want := dist != 1
						if got := c.At(x, y); got != want {
							t.Fatalf("V%d: alignment (%d,%d) center (%d,%d) = %v, want %v", ver, x, y, cx, cy, got, want)
						}
					}
				}
			}
		}
	}

	// 4. Check dark module at (8, 4*version + 9).
	if !c.At(8, 4*ver+9) {
		t.Fatalf("V%d: dark module (%d,%d) is light", ver, 8, 4*ver+9)
	}

	// 5. Read and verify both BCH(15,5) format info copies.
	for i := range 9 {
		isFunc[8][i] = true
		isFunc[i][8] = true
	}
	for i := range 8 {
		isFunc[8][size-1-i] = true
		isFunc[size-1-i][8] = true
	}
	var fmt1, fmt2 uint16
	for i := 0; i <= 5; i++ {
		if c.At(8, i) {
			fmt1 |= 1 << uint(i)
		}
	}
	if c.At(8, 7) {
		fmt1 |= 1 << 6
	}
	if c.At(8, 8) {
		fmt1 |= 1 << 7
	}
	if c.At(7, 8) {
		fmt1 |= 1 << 8
	}
	for i := 9; i < 15; i++ {
		if c.At(14-i, 8) {
			fmt1 |= 1 << uint(i)
		}
	}
	for i := 0; i < 8; i++ {
		if c.At(size-1-i, 8) {
			fmt2 |= 1 << uint(i)
		}
	}
	for i := 8; i < 15; i++ {
		if c.At(8, size-15+i) {
			fmt2 |= 1 << uint(i)
		}
	}
	if fmt1 != fmt2 {
		t.Fatalf("V%d: format info mismatch: copy1=0x%04X copy2=0x%04X", ver, fmt1, fmt2)
	}
	if !bch15Valid(fmt1) {
		t.Fatalf("V%d: format info 0x%04X failed BCH(15,5)", ver, fmt1)
	}
	rawFmt := (fmt1 ^ 0x5412) >> 10
	ecBits := rawFmt >> 3
	if ecBits != 0b00 {
		t.Fatalf("V%d: EC format bits = %02b, want 00 (level M)", ver, ecBits)
	}
	mask = int(rawFmt & 0x07)
	if fmt1 != tableC1M[mask] {
		t.Fatalf("V%d: format info 0x%04X != Table C.1 0x%04X for M mask %d", ver, fmt1, tableC1M[mask], mask)
	}

	// 6. Read and verify both BCH(18,6) version info copies for V >= 7.
	if ver >= 7 {
		var ver1, ver2 uint32
		for i := range 18 {
			a := size - 11 + i%3
			b := i / 3
			isFunc[b][a] = true
			isFunc[a][b] = true
			if c.At(a, b) {
				ver1 |= 1 << uint(i)
			}
			if c.At(b, a) {
				ver2 |= 1 << uint(i)
			}
		}
		if ver1 != ver2 {
			t.Fatalf("V%d: version info mismatch: topRight=0x%05X bottomLeft=0x%05X", ver, ver1, ver2)
		}
		if wantD1 := tableD1[ver]; ver1 != wantD1 || ver2 != wantD1 {
			t.Fatalf("V%d: version info copy1=0x%05X copy2=0x%05X, want Table D.1 0x%05X", ver, ver1, ver2, wantD1)
		}
		if !bch18Valid(ver1) {
			t.Fatalf("V%d: version info 0x%05X failed BCH(18,6)", ver, ver1)
		}
		if gotVer := int(ver1 >> 12); gotVer != ver {
			t.Fatalf("V%d: decoded version info = %d, want %d", ver, gotVer, ver)
		}
	}

	// 7. Verify chosen mask has minimal N1-N4 penalty (lower mask index wins ties).
	unmaskedAt := func(x, y int) bool {
		v := c.At(x, y)
		if !isFunc[y][x] && maskBit(mask, x, y) {
			return !v
		}
		return v
	}
	bestMask := 0
	bestPenalty := -1
	for m := range 8 {
		// Temporarily evaluate penalty with mask m applied to data modules only,
		// and format info for mask m.
		fBits := tableC1M[m]
		candidate := func(x, y int) bool {
			if !isFunc[y][x] {
				v := unmaskedAt(x, y)
				if maskBit(m, x, y) {
					return !v
				}
				return v
			}
			// Substitute format info modules for mask m.
			if x == 8 && y <= 5 {
				return (fBits>>uint(y))&1 == 1
			}
			if x == 8 && y == 7 {
				return (fBits>>6)&1 == 1
			}
			if x == 8 && y == 8 {
				return (fBits>>7)&1 == 1
			}
			if x == 7 && y == 8 {
				return (fBits>>8)&1 == 1
			}
			if y == 8 && x <= 5 {
				return (fBits>>uint(14-x))&1 == 1
			}
			if y == 8 && x >= size-8 {
				return (fBits>>uint(size-1-x))&1 == 1
			}
			if x == 8 && y >= size-7 {
				return (fBits>>uint(y-(size-15)))&1 == 1
			}
			return c.At(x, y)
		}
		p := testPenalty(candidate, size)
		if bestPenalty < 0 || p < bestPenalty {
			bestPenalty = p
			bestMask = m
		}
	}
	if mask != bestMask {
		t.Fatalf("V%d: chose mask %d, expected optimal mask %d (penalty %d)", ver, mask, bestMask, bestPenalty)
	}

	// 8. Extract unmasked bits in standard 2-column zigzag order skipping col 6.
	bits := make([]bool, 0, spec.totalCW*8+spec.remBits)
	up := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := range size {
			y := step
			if up {
				y = size - 1 - step
			}
			for j := range 2 {
				x := right - j
				if !isFunc[y][x] {
					bits = append(bits, unmaskedAt(x, y))
				}
			}
		}
		up = !up
	}

	wantBits := spec.totalCW*8 + spec.remBits
	if len(bits) != wantBits {
		t.Fatalf("V%d: extracted %d data+EC+rem bits, want %d", ver, len(bits), wantBits)
	}
	// Remainder bits must be zero (before masking).
	for i := spec.totalCW * 8; i < wantBits; i++ {
		if bits[i] {
			t.Fatalf("V%d: remainder bit %d is dark, want light", ver, i-spec.totalCW*8)
		}
	}

	// Assemble interleaved codewords.
	codewords = make([]byte, spec.totalCW)
	for i := range spec.totalCW {
		var b byte
		for j := range 8 {
			b <<= 1
			if bits[i*8+j] {
				b |= 1
			}
		}
		codewords[i] = b
	}

	// 9. De-interleave RS blocks and verify zero syndrome on every block.
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	maxDataLen := spec.g1Data
	if spec.g2Blocks > 0 {
		maxDataLen = spec.g2Data
	}
	for b := range spec.g1Blocks {
		dataBlocks[b] = make([]byte, spec.g1Data)
	}
	for b := range spec.g2Blocks {
		dataBlocks[spec.g1Blocks+b] = make([]byte, spec.g2Data)
	}
	idx := 0
	for col := range maxDataLen {
		for b := range numBlocks {
			if col < len(dataBlocks[b]) {
				dataBlocks[b][col] = codewords[idx]
				idx++
			}
		}
	}
	ecBlocks := make([][]byte, numBlocks)
	for b := range numBlocks {
		ecBlocks[b] = make([]byte, spec.ecPerBlock)
	}
	for col := range spec.ecPerBlock {
		for b := range numBlocks {
			ecBlocks[b][col] = codewords[idx]
			idx++
		}
	}
	if idx != spec.totalCW {
		t.Fatalf("V%d: de-interleave consumed %d codewords, want %d", ver, idx, spec.totalCW)
	}

	for b := range numBlocks {
		full := append(append([]byte(nil), dataBlocks[b]...), ecBlocks[b]...)
		for i := range spec.ecPerBlock {
			if syn := evalSyndrome(full, i); syn != 0 {
				t.Fatalf("V%d block %d: syndrome S_%d = 0x%02X, want 0x00", ver, b, i, syn)
			}
		}
	}

	// 10. Concatenate data codewords and decode Byte mode bit stream.
	var dataStream []byte
	for b := range numBlocks {
		dataStream = append(dataStream, dataBlocks[b]...)
	}
	dataBits := make([]bool, len(dataStream)*8)
	for i, cw := range dataStream {
		for j := range 8 {
			dataBits[i*8+j] = (cw>>(7-j))&1 == 1
		}
	}
	readBits := func(pos, n int) int {
		v := 0
		for i := range n {
			v <<= 1
			if dataBits[pos+i] {
				v |= 1
			}
		}
		return v
	}

	mode := readBits(0, 4)
	if mode != 0b0100 {
		t.Fatalf("V%d: mode indicator = %04b, want 0100 (Byte)", ver, mode)
	}
	ccBits := 8
	if ver >= 10 {
		ccBits = 16
	}
	count := readBits(4, ccBits)
	pos := 4 + ccBits
	payload = make([]byte, count)
	for i := range count {
		payload[i] = byte(readBits(pos, 8))
		pos += 8
	}

	// Terminator: up to 4 zero bits.
	term := min(4, len(dataBits)-pos)
	for i := range term {
		if dataBits[pos+i] {
			t.Fatalf("V%d: non-zero terminator bit %d", ver, i)
		}
	}
	pos += term

	// Zero-pad to byte boundary.
	for pos%8 != 0 {
		if dataBits[pos] {
			t.Fatalf("V%d: non-zero byte-alignment pad bit at %d", ver, pos)
		}
		pos++
	}

	// Alternating pad codewords 0xEC, 0x11.
	padIdx := 0
	pads := [2]byte{0xEC, 0x11}
	for bytePos := pos / 8; bytePos < len(dataStream); bytePos++ {
		if dataStream[bytePos] != pads[padIdx%2] {
			t.Fatalf("V%d: pad byte at %d = 0x%02X, want 0x%02X", ver, bytePos, dataStream[bytePos], pads[padIdx%2])
		}
		padIdx++
	}

	return payload, codewords, mask
}

func TestEncodeErrors(t *testing.T) {
	if _, err := qr.Encode(""); err == nil {
		t.Fatal("Encode(\"\") succeeded, want error")
	}
	if _, err := qr.Encode(strings.Repeat("x", 363)); err == nil {
		t.Fatal("Encode(363 bytes) succeeded, want error")
	}
	if _, err := qr.Encode(strings.Repeat("x", 1000)); err == nil {
		t.Fatal("Encode(1000 bytes) succeeded, want error")
	}
}

func TestAtOutOfBounds(t *testing.T) {
	c, err := qr.Encode("bounds")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	size := c.Size()
	coords := [][2]int{
		{-1, 0}, {0, -1}, {-1, -1}, {-100, -100},
		{size, 0}, {0, size}, {size, size}, {size + 50, size + 50},
	}
	for _, pt := range coords {
		if c.At(pt[0], pt[1]) {
			t.Fatalf("At(%d,%d) = true, want false for out-of-bounds", pt[0], pt[1])
		}
	}
}

func TestKnownVectorV1MHelloWorld(t *testing.T) {
	const input = "HELLO WORLD"
	c, err := qr.Encode(input)
	if err != nil {
		t.Fatalf("Encode(%q) failed: %v", input, err)
	}
	if c.Version() != 1 {
		t.Fatalf("Version() = %d, want 1", c.Version())
	}
	payload, codewords, _ := decodeAndVerify(t, c)
	if string(payload) != input {
		t.Fatalf("decoded payload = %q, want %q", payload, input)
	}
	// Independently computed ISO/IEC 18004 Byte-mode V1-M codewords for "HELLO WORLD":
	// 16 data codewords + 10 Reed-Solomon EC codewords over GF(256) poly 0x11D.
	wantCW := []byte{
		// data: mode(0100) count(00001011) "HELLO WORLD" term(0000) pad(EC,11,EC)
		64, 180, 132, 84, 196, 196, 242, 5, 116, 245, 36, 196, 64, 236, 17, 236,
		// RS EC codewords
		12, 75, 207, 154, 137, 79, 101, 9, 151, 204,
	}
	if !bytes.Equal(codewords, wantCW) {
		t.Fatalf("V1-M codewords mismatch:\n got: %v\nwant: %v", codewords, wantCW)
	}
}

func TestAllVersionBoundaries(t *testing.T) {
	prevCap := 0
	for _, spec := range testSpecs {
		// Minimum length that selects this version.
		minLen := prevCap + 1
		// Maximum length that fits in this version.
		maxLen := spec.byteCap

		for _, n := range []int{minLen, maxLen} {
			input := make([]byte, n)
			for i := range input {
				input[i] = byte((i*37 + spec.version*13) & 0xFF)
			}
			c, err := qr.Encode(string(input))
			if err != nil {
				t.Fatalf("V%d len=%d: Encode failed: %v", spec.version, n, err)
			}
			if c.Version() != spec.version {
				t.Fatalf("len=%d: Version() = %d, want %d", n, c.Version(), spec.version)
			}
			payload, _, _ := decodeAndVerify(t, c)
			if !bytes.Equal(payload, input) {
				t.Fatalf("V%d len=%d: decoded payload mismatch", spec.version, n)
			}
		}
		prevCap = maxLen
	}
}

func TestRealisticPairURIsAndUTF8(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"short_alpha", "veilnet://pair?v=1&m=a&k=dGVzdGtleQ"},
		{"alpha_uri", "veilnet://pair?v=1&mode=alpha&taint=abcd-efgh-jkmnp-qrst-uvwx-yz&psk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&host=laptop.local"},
		{"guardian_uri", "veilnet://pair?v=1&mode=guardian&url=https%3A%2F%2Fguardian.example.com%2Fv1%2Fenrol&tok=eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJub2RlLTEiLCJpYXQiOjE3MzUxMDAwMDB9.c2lnbmF0dXJlX2hlcmVfMTIzNDU2Nzg5MA&fp=sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
		{"utf8_multibyte", "veilnet://pair?name=café-東京-🔐"},
		{"binary_nul_ff", "\x00\x01\x7f\x80\xfe\xff"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := qr.Encode(tc.input)
			if err != nil {
				t.Fatalf("Encode failed: %v", err)
			}
			payload, _, _ := decodeAndVerify(t, c)
			if string(payload) != tc.input {
				t.Fatalf("decoded payload = %q, want %q", payload, tc.input)
			}
		})
	}
}

func TestRenderHalfBlockRoundTrip(t *testing.T) {
	lengths := []int{11, 20, 110, 362} // V1, V2, V7, V14
	for _, n := range lengths {
		input := strings.Repeat("A", n)
		c, err := qr.Encode(input)
		if err != nil {
			t.Fatalf("len=%d: Encode failed: %v", n, err)
		}
		rendered := c.RenderHalfBlock()
		if strings.ContainsRune(rendered, '\x1b') {
			t.Fatalf("V%d: RenderHalfBlock contains ANSI escape byte", c.Version())
		}
		if !strings.HasSuffix(rendered, "\n") {
			t.Fatalf("V%d: RenderHalfBlock missing trailing newline", c.Version())
		}

		size := c.Size()
		totalSide := size + 8 // 4-module quiet zone on each side
		if totalSide%2 != 1 {
			t.Fatalf("V%d: expected odd total height %d", c.Version(), totalSide)
		}
		lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
		wantLines := (totalSide + 1) / 2
		if len(lines) != wantLines {
			t.Fatalf("V%d: got %d lines, want %d", c.Version(), len(lines), wantLines)
		}

		for rowPair, line := range lines {
			runes := []rune(line)
			if len(runes) != totalSide {
				t.Fatalf("V%d line %d: got %d runes, want %d", c.Version(), rowPair, len(runes), totalSide)
			}
			yTop := rowPair * 2
			yBot := yTop + 1
			for x, r := range runes {
				var gotTop, gotBot bool
				switch r {
				case ' ':
					gotTop, gotBot = false, false
				case '▀':
					gotTop, gotBot = true, false
				case '▄':
					gotTop, gotBot = false, true
				case '█':
					gotTop, gotBot = true, true
				default:
					t.Fatalf("V%d (%d,%d): unexpected rune %q", c.Version(), x, rowPair, r)
				}

				wantAt := func(px, py int) bool {
					if px < 4 || py < 4 || px >= size+4 || py >= size+4 {
						return false // quiet zone or odd-height padding
					}
					return c.At(px-4, py-4)
				}
				if want := wantAt(x, yTop); gotTop != want {
					t.Fatalf("V%d top (%d,%d): got %v, want %v", c.Version(), x, yTop, gotTop, want)
				}
				if want := wantAt(x, yBot); gotBot != want {
					t.Fatalf("V%d bot (%d,%d): got %v, want %v", c.Version(), x, yBot, gotBot, want)
				}
			}
		}
	}
}

func TestRenderASCIIRoundTrip(t *testing.T) {
	lengths := []int{11, 20, 110, 362} // V1, V2, V7, V14
	for _, n := range lengths {
		input := strings.Repeat("B", n)
		c, err := qr.Encode(input)
		if err != nil {
			t.Fatalf("len=%d: Encode failed: %v", n, err)
		}
		rendered := c.RenderASCII()
		if strings.ContainsRune(rendered, '\x1b') {
			t.Fatalf("V%d: RenderASCII contains ANSI escape byte", c.Version())
		}
		if !strings.HasSuffix(rendered, "\n") {
			t.Fatalf("V%d: RenderASCII missing trailing newline", c.Version())
		}

		size := c.Size()
		totalSide := size + 8
		lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
		if len(lines) != totalSide {
			t.Fatalf("V%d: got %d lines, want %d", c.Version(), len(lines), totalSide)
		}
		for y, line := range lines {
			if len(line) != totalSide*2 {
				t.Fatalf("V%d line %d: got width %d, want %d", c.Version(), y, len(line), totalSide*2)
			}
			for x := range totalSide {
				cell := line[x*2 : x*2+2]
				var got bool
				switch cell {
				case "##":
					got = true
				case "  ":
					got = false
				default:
					t.Fatalf("V%d (%d,%d): unexpected cell %q", c.Version(), x, y, cell)
				}
				want := false
				if x >= 4 && y >= 4 && x < size+4 && y < size+4 {
					want = c.At(x-4, y-4)
				}
				if got != want {
					t.Fatalf("V%d (%d,%d): got %v, want %v", c.Version(), x, y, got, want)
				}
			}
		}
	}
}

func TestDeterminismAndConcurrency(t *testing.T) {
	const input = "veilnet://pair?v=1&mode=alpha&taint=abcd-efgh"
	c1, err := qr.Encode(input)
	if err != nil {
		t.Fatalf("Encode 1 failed: %v", err)
	}
	c2, err := qr.Encode(input)
	if err != nil {
		t.Fatalf("Encode 2 failed: %v", err)
	}
	if c1.RenderHalfBlock() != c2.RenderHalfBlock() {
		t.Fatal("Encode is not deterministic")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c1.Version()
			_ = c1.Size()
			_ = c1.RenderHalfBlock()
			_ = c1.RenderASCII()
			for y := range c1.Size() {
				for x := range c1.Size() {
					_ = c1.At(x, y)
				}
			}
		}()
	}
	wg.Wait()
}

func TestTestPenaltyN4Symmetry(t *testing.T) {
	const size = 10 // total = 100 modules for exact percentages

	makeGrid := func(darkCount int, invert bool) func(x, y int) bool {
		return func(x, y int) bool {
			dark := y*size+x < darkCount
			if invert {
				return !dark
			}
			return dark
		}
	}

	cases := []struct {
		name      string
		darkCount int
		wantN4    int
	}{
		{"40_vs_60", 40, 20},
		{"45_vs_55", 45, 10},
		{"0_vs_100", 0, 100},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			low := testPenalty(makeGrid(tc.darkCount, false), size)
			high := testPenalty(makeGrid(tc.darkCount, true), size)
			if low != high {
				t.Errorf("N4 asymmetry: %d%% penalty=%d, %d%% penalty=%d",
					tc.darkCount, low, 100-tc.darkCount, high)
			}
			// For 0_vs_100 on 10x10: N1=20*(10-2)=160, N2=9*9*3=243, N3=0.
			if tc.darkCount == 0 {
				want := 160 + 243 + tc.wantN4
				if low != want {
					t.Errorf("0%% penalty=%d, want %d (N4=%d)", low, want, tc.wantN4)
				}
			}
			// For 40_vs_60 on 10x10: N1=10*8+10*4=120, N2=(3*9+5*9)*3=216, N3=0.
			if tc.darkCount == 40 {
				want := 120 + 216 + tc.wantN4
				if low != want {
					t.Errorf("40%% penalty=%d, want %d (N4=%d)", low, want, tc.wantN4)
				}
			}
		})
	}
}

func BenchmarkEncode(b *testing.B) {
	cases := []struct {
		name    string
		payload string
	}{
		{"min_1B", "a"},
		{"typical_80B", strings.Repeat("veilnet-qr-payload-", 4) + "1234"},
		{"v14m_362B", strings.Repeat("0123456789abcdef", 22) + "0123456789"},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := qr.Encode(tc.payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
