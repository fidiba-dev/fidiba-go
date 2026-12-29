package fidiba

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// A bounded decoder for the coverage meta-data and counter data a binary built with -cover writes through
// runtime/coverage (WriteMeta, WriteCounters). The formats are those of the toolchain's internal/coverage packages
// (defs.go, decodemeta, decodecounter), which cannot be imported. Every length and index is checked against the
// bytes actually there, so a malformed or unexpected input is an error, never a panic or an unbounded allocation.

var (
	covMetaMagic    = [4]byte{0x00, 0x63, 0x76, 0x6d}
	covCounterMagic = [4]byte{0x00, 0x63, 0x77, 0x6d}
)

const (
	covMetaFileHeaderSize = 56 // MetaFileHeader
	covMetaPkgHeaderSize  = 44 // MetaSymbolHeader (CovMetaHeaderSize)
	covCounterHeaderSize  = 32 // CounterFileHeader
	covSegmentHeaderSize  = 16 // CounterSegmentHeader
	covFooterSize         = 16 // CounterFileFooter

	covModeAtomic   = 3 // CtrModeAtomic
	covGranPerBlock = 1 // CtrGranularityPerBlock

	covFlavorRaw  = 1 // CtrRaw
	covFlavorULEB = 2 // CtrULeb128
)

var errCovFormat = errors.New("coverage data in an unexpected format")

// covMeta is a decoded meta-data file: every instrumented package, in the order counter data names them.
type covMeta struct {
	mode, gran uint8
	hash       [16]byte
	pkgs       []covPkg
}

type covPkg struct {
	path, module string
	funcs        []covFunc
}

type covFunc struct {
	name, file string
	units      []covUnit
	lit        bool
}

// covUnit is one coverable unit (a block), by where it starts; its counter is at the same index in the
// function's counters.
type covUnit struct{ stLine, stCol uint32 }

// covReader reads little-endian values and ULEB128s from a slice; the first error sticks.
type covReader struct {
	b   []byte
	off int
	err error
}

func (r *covReader) fail() {
	if r.err == nil {
		r.err = errCovFormat
	}
}

func (r *covReader) need(n int) bool {
	if r.err != nil || n < 0 || n > len(r.b)-r.off {
		r.fail()
		return false
	}
	return true
}

func (r *covReader) u8() uint8 {
	if !r.need(1) {
		return 0
	}
	r.off++
	return r.b[r.off-1]
}

func (r *covReader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	r.off += 4
	return binary.LittleEndian.Uint32(r.b[r.off-4:])
}

func (r *covReader) u64() uint64 {
	if !r.need(8) {
		return 0
	}
	r.off += 8
	return binary.LittleEndian.Uint64(r.b[r.off-8:])
}

func (r *covReader) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	r.off += n
	return r.b[r.off-n : r.off]
}

// uleb reads an unsigned LEB128 of at most 64 bits.
func (r *covReader) uleb() uint64 {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		if shift > 63 || !r.need(1) {
			r.fail()
			return 0
		}
		c := r.b[r.off]
		r.off++
		if shift == 63 && c > 1 {
			r.fail()
			return 0
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v
		}
	}
}

// count reads a ULEB128 count of items that each take at least minBytes of what is left.
func (r *covReader) count(minBytes int) int {
	n := r.uleb()
	if r.err != nil || n > uint64(len(r.b)-r.off)/uint64(minBytes) {
		r.fail()
		return 0
	}
	return int(n)
}

// strtab reads a string table: a count, then each string's length and bytes.
func (r *covReader) strtab() []string {
	n := r.count(1)
	out := make([]string, 0, n)
	for i := 0; i < n && r.err == nil; i++ {
		l := r.count(1)
		out = append(out, string(r.bytes(l)))
	}
	return out
}

func strAt(tab []string, i uint64) (string, bool) {
	if i >= uint64(len(tab)) {
		return "", false
	}
	return tab[i], true
}

// decodeCovMeta decodes what runtime/coverage.WriteMeta wrote.
func decodeCovMeta(b []byte) (*covMeta, error) {
	r := &covReader{b: b}
	magic := r.bytes(4)
	version := r.u32()
	total := r.u64()
	entries := r.u64()
	var m covMeta
	copy(m.hash[:], r.bytes(16))
	r.u32() // file string table offset
	r.u32() // and length: unused
	m.mode, m.gran = r.u8(), r.u8()
	r.bytes(6)
	if r.err != nil {
		return nil, r.err
	}
	switch {
	case [4]byte(magic) != covMetaMagic:
		return nil, fmt.Errorf("%w (meta-data magic)", errCovFormat)
	case version != 1:
		return nil, fmt.Errorf("%w (meta-data version %d)", errCovFormat, version)
	case total != uint64(len(b)):
		return nil, fmt.Errorf("%w (meta-data length)", errCovFormat)
	case entries > uint64(len(b)-covMetaFileHeaderSize)/16:
		return nil, fmt.Errorf("%w (package count)", errCovFormat)
	}
	offs := make([]uint64, entries)
	for i := range offs {
		offs[i] = r.u64()
	}
	lens := make([]uint64, entries)
	for i := range lens {
		lens[i] = r.u64()
	}
	if r.err != nil {
		return nil, r.err
	}
	m.pkgs = make([]covPkg, 0, entries)
	for i := range offs {
		if offs[i] > total || lens[i] > total-offs[i] {
			return nil, fmt.Errorf("%w (package %d bounds)", errCovFormat, i)
		}
		p, err := decodeCovPkg(b[offs[i] : offs[i]+lens[i]])
		if err != nil {
			return nil, fmt.Errorf("package %d: %w", i, err)
		}
		m.pkgs = append(m.pkgs, p)
	}
	return &m, nil
}

// decodeCovPkg decodes one package's meta-data symbol.
func decodeCovPkg(b []byte) (covPkg, error) {
	var p covPkg
	r := &covReader{b: b}
	length := r.u32()
	name, path, module := r.u32(), r.u32(), r.u32()
	r.bytes(16 + 4) // hash, unused byte and padding
	r.u32()         // files
	nfuncs := r.u32()
	if r.err != nil {
		return p, r.err
	}
	if uint64(length) != uint64(len(b)) || uint64(nfuncs) > uint64(len(b)-covMetaPkgHeaderSize)/4 {
		return p, fmt.Errorf("%w (package header)", errCovFormat)
	}
	foffs := make([]uint32, nfuncs)
	for i := range foffs {
		foffs[i] = r.u32()
	}
	tab := r.strtab()
	if r.err != nil {
		return p, r.err
	}
	var ok1, ok2 bool
	_, ok0 := strAt(tab, uint64(name))
	p.path, ok1 = strAt(tab, uint64(path))
	p.module, ok2 = strAt(tab, uint64(module))
	if !ok0 || !ok1 || !ok2 {
		return p, fmt.Errorf("%w (package strings)", errCovFormat)
	}
	p.funcs = make([]covFunc, 0, nfuncs)
	for i, foff := range foffs {
		if uint64(foff) < uint64(covMetaPkgHeaderSize)+4*uint64(i) || uint64(foff) >= uint64(len(b)) {
			return p, fmt.Errorf("%w (function %d offset)", errCovFormat, i)
		}
		fr := &covReader{b: b, off: int(foff)}
		nunits := fr.count(5)
		fname, ok1 := strAt(tab, fr.uleb())
		file, ok2 := strAt(tab, fr.uleb())
		f := covFunc{name: fname, file: file, units: make([]covUnit, 0, nunits)}
		for k := 0; k < nunits && fr.err == nil; k++ {
			u := covUnit{stLine: uint32(fr.uleb()), stCol: uint32(fr.uleb())}
			fr.uleb() // end line
			fr.uleb() // end column
			fr.uleb() // statements
			f.units = append(f.units, u)
		}
		f.lit = fr.uleb() != 0
		if fr.err != nil || !ok1 || !ok2 {
			return p, fmt.Errorf("%w (function %d)", errCovFormat, i)
		}
		p.funcs = append(p.funcs, f)
	}
	return p, nil
}

// decodeCovCounters calls fn for each function with a live counter in what runtime/coverage.WriteCounters wrote
// (one segment), checked against the meta-data it must belong to. counters is reused between calls.
func decodeCovCounters(b []byte, m *covMeta, fn func(pkg, fun uint32, counters []uint32)) error {
	if len(b) < covCounterHeaderSize+covSegmentHeaderSize+covFooterSize {
		return fmt.Errorf("%w (counter data too short)", errCovFormat)
	}
	r := &covReader{b: b[:len(b)-covFooterSize]}
	magic := r.bytes(4)
	version := r.u32()
	hash := r.bytes(16)
	flavor := r.u8()
	big := r.u8()
	r.bytes(6)
	ft := &covReader{b: b, off: len(b) - covFooterSize}
	fmagic := ft.bytes(4)
	ft.u32()
	segs := ft.u32()
	switch {
	case r.err != nil || ft.err != nil:
		return errCovFormat
	case [4]byte(magic) != covCounterMagic || [4]byte(fmagic) != covCounterMagic:
		return fmt.Errorf("%w (counter magic)", errCovFormat)
	case version != 1:
		return fmt.Errorf("%w (counter version %d)", errCovFormat, version)
	case [16]byte(hash) != m.hash:
		return fmt.Errorf("%w (counter data for other meta-data)", errCovFormat)
	case segs != 1:
		return fmt.Errorf("%w (%d counter segments)", errCovFormat, segs)
	case flavor != covFlavorRaw && flavor != covFlavorULEB, big > 1:
		return fmt.Errorf("%w (counter flavor)", errCovFormat)
	}
	entries := r.u64()
	strLen, argsLen := r.u32(), r.u32()
	r.bytes(int(strLen))
	r.bytes(int(argsLen))
	if r.err != nil {
		return fmt.Errorf("%w (segment header)", errCovFormat)
	}
	if pad := r.off % 4; pad != 0 {
		r.bytes(4 - pad)
	}
	read := func() uint32 {
		switch {
		case flavor == covFlavorULEB:
			v := r.uleb()
			if v > 0xffffffff {
				r.fail()
			}
			return uint32(v)
		case big == 1:
			if !r.need(4) {
				return 0
			}
			r.off += 4
			return binary.BigEndian.Uint32(r.b[r.off-4:])
		default:
			return r.u32()
		}
	}
	// Each entry takes at least four bytes (raw) or four ULEB128s (one byte each, three plus one counter).
	if entries > uint64(len(r.b)-r.off)/4 {
		return fmt.Errorf("%w (counter entries)", errCovFormat)
	}
	var ctrs []uint32
	for e := uint64(0); e < entries; e++ {
		nc, pkg, fun := read(), read(), read()
		if r.err != nil {
			return fmt.Errorf("%w (counter entry)", errCovFormat)
		}
		if uint64(pkg) >= uint64(len(m.pkgs)) || uint64(fun) >= uint64(len(m.pkgs[pkg].funcs)) ||
			int(nc) != len(m.pkgs[pkg].funcs[fun].units) {
			return fmt.Errorf("%w (counters for a function the meta-data does not have)", errCovFormat)
		}
		ctrs = ctrs[:0]
		for i := uint32(0); i < nc; i++ {
			ctrs = append(ctrs, read())
		}
		if r.err != nil {
			return fmt.Errorf("%w (counters)", errCovFormat)
		}
		fn(pkg, fun, ctrs)
	}
	if r.off != len(r.b) {
		return fmt.Errorf("%w (bytes after the counters)", errCovFormat)
	}
	return nil
}
