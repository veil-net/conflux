// Package qr encodes strings as ISO/IEC 18004 QR Code Model 2 symbols
// (Byte mode, error correction level M, versions 1–14) and renders them
// as terminal text using UTF-8 half-blocks or plain ASCII.
//
// It uses only the Go standard library and emits no ANSI escape sequences.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// maxVersion is the highest QR version supported (version 14-M holds 362 bytes).
	maxVersion = 14

	// quietZone is the required light border width in modules on all four sides.
	quietZone = 4

	// modeByte is the ISO/IEC 18004 Byte mode indicator (0b0100).
	modeByte = 0b0100

	// ecFormatBitsM is the 2-bit format indicator for error correction level M (0b00).
	ecFormatBitsM = 0b00

	// formatPoly is the BCH(15,5) generator polynomial for format information.
	formatPoly = 0x537

	// formatMask is the XOR mask applied to the 15-bit format string.
	formatMask = 0x5412

	// versionPoly is the BCH(18,6) generator polynomial for version information (V >= 7).
	versionPoly = 0x1F25

	// gfPrimitive is the primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 for GF(256).
	gfPrimitive = 0x11D
)

// versionSpec captures ISO/IEC 18004 Table 1, Table 9 (EC level M), and Table E.1
// parameters for a single QR Code Model 2 version.
type versionSpec struct {
	version    int
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
	byteCap    int
	remBits    int
	align      []int
}

// versionSpecs lists parameters for versions 1 through 14 at EC level M.
var versionSpecs = [maxVersion]versionSpec{
	{version: 1, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, byteCap: 14, remBits: 0},
	{version: 2, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, byteCap: 26, remBits: 7, align: []int{6, 18}},
	{version: 3, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, byteCap: 42, remBits: 7, align: []int{6, 22}},
	{version: 4, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, byteCap: 62, remBits: 7, align: []int{6, 26}},
	{version: 5, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, byteCap: 84, remBits: 7, align: []int{6, 30}},
	{version: 6, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, byteCap: 106, remBits: 7, align: []int{6, 34}},
	{version: 7, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, byteCap: 122, remBits: 0, align: []int{6, 22, 38}},
	{version: 8, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, byteCap: 152, remBits: 0, align: []int{6, 24, 42}},
	{version: 9, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, byteCap: 180, remBits: 0, align: []int{6, 26, 46}},
	{version: 10, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, byteCap: 213, remBits: 0, align: []int{6, 28, 50}},
	{version: 11, ecPerBlock: 30, g1Blocks: 1, g1Data: 50, g2Blocks: 4, g2Data: 51, byteCap: 251, remBits: 0, align: []int{6, 30, 54}},
	{version: 12, ecPerBlock: 22, g1Blocks: 6, g1Data: 36, g2Blocks: 2, g2Data: 37, byteCap: 287, remBits: 0, align: []int{6, 32, 58}},
	{version: 13, ecPerBlock: 22, g1Blocks: 8, g1Data: 37, g2Blocks: 1, g2Data: 38, byteCap: 331, remBits: 0, align: []int{6, 34, 62}},
	{version: 14, ecPerBlock: 24, g1Blocks: 4, g1Data: 40, g2Blocks: 5, g2Data: 41, byteCap: 362, remBits: 3, align: []int{6, 26, 46, 66}},
}

// maxBytes is the Byte-mode capacity of version 14-M (362 bytes).
var maxBytes = versionSpecs[len(versionSpecs)-1].byteCap

var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= gfPrimitive
		}
	}
	for i := 255; i < len(gfExp); i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// Code is an encoded ISO/IEC 18004 QR Code Model 2 symbol.
// It is immutable after construction and safe for concurrent reads.
type Code struct {
	version int
	size    int
	modules []bool // row-major (y*size + x), true for dark, false for light
}

// Encode encodes data as a Byte-mode, error correction level M QR Code Model 2
// symbol using the smallest version from 1 through 14 that fits len(data).
// It returns an error if data is empty or exceeds the 362-byte capacity of version 14-M.
func Encode(data string) (*Code, error) {
	n := len(data)
	if n == 0 {
		return nil, errors.New("qr: data must not be empty")
	}
	if n > maxBytes {
		return nil, fmt.Errorf("qr: data length %d exceeds version 14-M capacity of %d bytes", n, maxBytes)
	}

	var spec versionSpec
	for _, s := range versionSpecs {
		if n <= s.byteCap {
			spec = s
			break
		}
	}

	dataCW := buildDataCodewords([]byte(data), spec)
	allBits := interleaveAndECC(dataCW, spec)

	size := 17 + 4*spec.version
	base := make([]bool, size*size)
	isFunc := make([]bool, size*size)

	placeFunctionPatterns(base, isFunc, spec, size)
	placeDataBits(base, isFunc, size, allBits)

	bestPenalty := -1
	var bestModules []bool

	candidate := make([]bool, size*size)
	for mask := range 8 {
		copy(candidate, base)
		applyMask(candidate, isFunc, size, mask)
		placeFormatInfo(candidate, isFunc, size, mask)
		p := computePenalty(candidate, size)
		if bestPenalty < 0 || p < bestPenalty {
			bestPenalty = p
			bestModules = make([]bool, len(candidate))
			copy(bestModules, candidate)
		}
	}

	return &Code{
		version: spec.version,
		size:    size,
		modules: bestModules,
	}, nil
}

// Version returns the QR code version (1–14).
func (c *Code) Version() int {
	return c.version
}

// Size returns the matrix side length in modules (21 + 4*(version-1)),
// excluding the quiet zone.
func (c *Code) Size() int {
	return c.size
}

// At reports whether the module at column x, row y is dark (true) or light (false).
// Out-of-bounds coordinates return false.
func (c *Code) At(x, y int) bool {
	if x < 0 || y < 0 || x >= c.size || y >= c.size {
		return false
	}
	return c.modules[y*c.size+x]
}

// RenderHalfBlock renders the QR code with a 4-module light quiet zone on all
// four sides using UTF-8 half-block characters ('▀', '▄', '█', ' ').
// Dark modules are drawn as ink ('█') and light modules as space (' '),
// matching RenderASCII. When the total height (Size()+8) is odd, the final
// bottom half-row is padded as light. The output contains no ANSI escape
// sequences and ends with a single newline.
func (c *Code) RenderHalfBlock() string {
	total := c.size + 2*quietZone
	rows := (total + 1) / 2

	var sb strings.Builder
	// Worst case is 3 UTF-8 bytes per rune ('█'/'▀'/'▄') plus newline.
	sb.Grow(rows * (total*3 + 1))

	for y := 0; y < total; y += 2 {
		for x := range total {
			top := c.At(x-quietZone, y-quietZone)
			bot := false
			if y+1 < total {
				bot = c.At(x-quietZone, y+1-quietZone)
			}
			switch {
			case top && bot:
				sb.WriteRune('█')
			case top:
				sb.WriteRune('▀')
			case bot:
				sb.WriteRune('▄')
			default:
				sb.WriteByte(' ')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// RenderASCII renders the QR code with a 4-module light quiet zone on all four
// sides using "##" for dark modules and "  " for light modules.
// The output contains no ANSI escape sequences and ends with a single newline.
func (c *Code) RenderASCII() string {
	total := c.size + 2*quietZone

	var sb strings.Builder
	sb.Grow(total * (total*2 + 1))

	for y := range total {
		for x := range total {
			if c.At(x-quietZone, y-quietZone) {
				sb.WriteString("##")
			} else {
				sb.WriteString("  ")
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

type bitWriter struct {
	bits []bool
}

func (w *bitWriter) write(val, width int) {
	for i := width - 1; i >= 0; i-- {
		w.bits = append(w.bits, (val>>uint(i))&1 == 1)
	}
}

func buildDataCodewords(payload []byte, spec versionSpec) []byte {
	totalDataCW := spec.g1Blocks*spec.g1Data + spec.g2Blocks*spec.g2Data
	totalDataBits := totalDataCW * 8

	ccBits := 8
	if spec.version >= 10 {
		ccBits = 16
	}

	bw := bitWriter{bits: make([]bool, 0, totalDataBits)}
	bw.write(modeByte, 4)
	bw.write(len(payload), ccBits)
	for _, b := range payload {
		bw.write(int(b), 8)
	}

	// Up to 4 terminator zero bits.
	term := min(4, totalDataBits-len(bw.bits))
	bw.write(0, term)

	// Pad to byte boundary with zero bits.
	if rem := len(bw.bits) % 8; rem != 0 {
		bw.write(0, 8-rem)
	}

	out := make([]byte, 0, totalDataCW)
	for i := 0; i < len(bw.bits); i += 8 {
		var b byte
		for j := range 8 {
			b <<= 1
			if bw.bits[i+j] {
				b |= 1
			}
		}
		out = append(out, b)
	}

	// Alternating pad bytes 0xEC, 0x11.
	pads := [2]byte{0xEC, 0x11}
	for i := 0; len(out) < totalDataCW; i++ {
		out = append(out, pads[i%2])
	}
	return out
}

func rsGeneratorPoly(degree int) []byte {
	g := []byte{1}
	for i := range degree {
		root := gfExp[i]
		next := make([]byte, len(g)+1)
		for j, c := range g {
			next[j] ^= c
			next[j+1] ^= gfMul(c, root)
		}
		g = next
	}
	return g
}

func rsComputeECC(data []byte, gen []byte) []byte {
	deg := len(gen) - 1
	rem := make([]byte, deg)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[deg-1] = 0
		if factor != 0 {
			for j := range deg {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

func interleaveAndECC(dataCW []byte, spec versionSpec) []bool {
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, numBlocks)
	offset := 0
	for range spec.g1Blocks {
		dataBlocks = append(dataBlocks, dataCW[offset:offset+spec.g1Data])
		offset += spec.g1Data
	}
	for range spec.g2Blocks {
		dataBlocks = append(dataBlocks, dataCW[offset:offset+spec.g2Data])
		offset += spec.g2Data
	}

	gen := rsGeneratorPoly(spec.ecPerBlock)
	ecBlocks := make([][]byte, numBlocks)
	for i, blk := range dataBlocks {
		ecBlocks[i] = rsComputeECC(blk, gen)
	}

	maxDataLen := spec.g1Data
	if spec.g2Blocks > 0 {
		maxDataLen = spec.g2Data
	}

	totalCW := len(dataCW) + numBlocks*spec.ecPerBlock
	interleaved := make([]byte, 0, totalCW)
	for col := range maxDataLen {
		for _, blk := range dataBlocks {
			if col < len(blk) {
				interleaved = append(interleaved, blk[col])
			}
		}
	}
	for col := range spec.ecPerBlock {
		for _, blk := range ecBlocks {
			interleaved = append(interleaved, blk[col])
		}
	}

	bits := make([]bool, len(interleaved)*8+spec.remBits)
	for i, cw := range interleaved {
		for j := range 8 {
			bits[i*8+j] = (cw>>uint(7-j))&1 == 1
		}
	}
	return bits
}

func setFunc(grid, isFunc []bool, size, x, y int, dark bool) {
	idx := y*size + x
	grid[idx] = dark
	isFunc[idx] = true
}

func placeFunctionPatterns(grid, isFunc []bool, spec versionSpec, size int) {
	// Three 7x7 finder patterns with 1-module light separators.
	finders := [3][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}}
	for _, f := range finders {
		fx, fy := f[0], f[1]
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := fx+dx, fy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dark := false
				if dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 {
					dist := max(abs(dx-3), abs(dy-3))
					dark = dist != 2
				}
				setFunc(grid, isFunc, size, x, y, dark)
			}
		}
	}

	// Timing patterns on row 6 and column 6.
	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		setFunc(grid, isFunc, size, i, 6, dark)
		setFunc(grid, isFunc, size, 6, i, dark)
	}

	// Alignment patterns (skipping the three finder corners).
	if len(spec.align) > 0 {
		last := spec.align[len(spec.align)-1]
		for _, cy := range spec.align {
			for _, cx := range spec.align {
				if (cx == 6 && cy == 6) || (cx == 6 && cy == last) || (cx == last && cy == 6) {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						dist := max(abs(dx), abs(dy))
						setFunc(grid, isFunc, size, cx+dx, cy+dy, dist != 1)
					}
				}
			}
		}
	}

	// Reserve format info areas and place the fixed dark module at (8, 4*version+9).
	for i := range 9 {
		if i != 6 {
			setFunc(grid, isFunc, size, 8, i, false)
			setFunc(grid, isFunc, size, i, 8, false)
		}
	}
	for i := range 8 {
		setFunc(grid, isFunc, size, size-1-i, 8, false)
		setFunc(grid, isFunc, size, 8, size-1-i, false)
	}
	setFunc(grid, isFunc, size, 8, 4*spec.version+9, true)

	// Version info areas for version >= 7.
	if spec.version >= 7 {
		bits := versionInfoBits(spec.version)
		for i := range 18 {
			dark := (bits>>uint(i))&1 == 1
			a := size - 11 + i%3
			b := i / 3
			setFunc(grid, isFunc, size, a, b, dark)
			setFunc(grid, isFunc, size, b, a, dark)
		}
	}
}

func formatInfoBits(mask int) uint16 {
	data := uint32((ecFormatBitsM << 3) | mask)
	rem := data << 10
	for i := 4; i >= 0; i-- {
		if rem&(1<<uint(i+10)) != 0 {
			rem ^= formatPoly << uint(i)
		}
	}
	return uint16(((data << 10) | rem) ^ formatMask)
}

func versionInfoBits(version int) uint32 {
	data := uint32(version) << 12
	rem := data
	for i := 5; i >= 0; i-- {
		if rem&(1<<uint(i+12)) != 0 {
			rem ^= versionPoly << uint(i)
		}
	}
	return data | rem
}

func placeFormatInfo(grid, isFunc []bool, size, mask int) {
	bits := formatInfoBits(mask)
	bit := func(i int) bool {
		return (bits>>uint(i))&1 == 1
	}

	// Copy 1 (top-left).
	for i := 0; i <= 5; i++ {
		setFunc(grid, isFunc, size, 8, i, bit(i))
	}
	setFunc(grid, isFunc, size, 8, 7, bit(6))
	setFunc(grid, isFunc, size, 8, 8, bit(7))
	setFunc(grid, isFunc, size, 7, 8, bit(8))
	for i := 9; i < 15; i++ {
		setFunc(grid, isFunc, size, 14-i, 8, bit(i))
	}

	// Copy 2 (top-right and bottom-left).
	for i := 0; i < 8; i++ {
		setFunc(grid, isFunc, size, size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		setFunc(grid, isFunc, size, 8, size-15+i, bit(i))
	}

	// Fixed dark module at (8, size-8).
	setFunc(grid, isFunc, size, 8, size-8, true)
}

func placeDataBits(grid, isFunc []bool, size int, bits []bool) {
	bitIdx := 0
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
				idx := y*size + x
				if !isFunc[idx] && bitIdx < len(bits) {
					grid[idx] = bits[bitIdx]
					bitIdx++
				}
			}
		}
		up = !up
	}
}

func applyMask(grid, isFunc []bool, size, mask int) {
	for y := range size {
		for x := range size {
			idx := y*size + x
			if isFunc[idx] {
				continue
			}
			if maskMatches(mask, x, y) {
				grid[idx] = !grid[idx]
			}
		}
	}
}

func maskMatches(mask, x, y int) bool {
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
		return false
	}
}

// computePenalty scores a candidate matrix under ISO/IEC 18004 rules N1–N4.
func computePenalty(grid []bool, size int) int {
	at := func(x, y int) bool {
		return grid[y*size+x]
	}
	atPadded := func(x, y int) bool {
		if x < 0 || y < 0 || x >= size || y >= size {
			return false
		}
		return grid[y*size+x]
	}

	penalty := 0

	// N1: adjacent same-color modules in rows and columns (5+ adds runLen-2).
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

	// N2: each 2x2 same-color block adds 3.
	for y := range size - 1 {
		for x := range size - 1 {
			c := at(x, y)
			if c == at(x+1, y) && c == at(x, y+1) && c == at(x+1, y+1) {
				penalty += 3
			}
		}
	}

	// N3: 1:1:3:1:1 finder-like pattern preceded or followed by 4 light modules.
	finderRight := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
	finderLeft := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
	for y := range size {
		for start := -4; start <= size-7; start++ {
			mRight, mLeft := true, true
			for k := range 11 {
				v := atPadded(start+k, y)
				if v != finderRight[k] {
					mRight = false
				}
				if v != finderLeft[k] {
					mLeft = false
				}
			}
			if mRight {
				penalty += 40
			}
			if mLeft {
				penalty += 40
			}
		}
	}
	for x := range size {
		for start := -4; start <= size-7; start++ {
			mRight, mLeft := true, true
			for k := range 11 {
				v := atPadded(x, start+k)
				if v != finderRight[k] {
					mRight = false
				}
				if v != finderLeft[k] {
					mLeft = false
				}
			}
			if mRight {
				penalty += 40
			}
			if mLeft {
				penalty += 40
			}
		}
	}

	// N4: deviation of dark module proportion from 50% in 5% steps.
	dark := 0
	for _, m := range grid {
		if m {
			dark++
		}
	}
	total := size * size
	pct := (dark * 100) / total
	prev := (pct / 5) * 5
	next := prev + 5
	penalty += min(abs(prev-50)/5, abs(next-50)/5) * 10

	return penalty
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
