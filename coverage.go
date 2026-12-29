package fidiba

// Coverage mode (sdks/spec/wire-format.md "Coverage mode", design 5d-2 and 5c in docs/design/agents-incidents.md):
// in replay mode with FIDIBA_COVERAGE_DIR set, the SDK records which of the app's own functions each replayed
// exchange ran, for the impact index (component 17). Go has no runtime hook for this: the app must be built with
// `-cover -covermode=atomic` (and usually `-coverpkg=<module>/...`), and the SDK reads the toolchain's counters
// through runtime/coverage at each exchange's start and end. A counter that changed since the last take is a block
// that ran in the period between them; the block's function (its innermost func declaration or literal in the
// source on disk) ran. Counters are never cleared: comparing with the last take loses no increment that lands
// between reading and clearing. Without -cover (or without atomic mode) coverage cannot start: one warning and a
// truncated startup line, so the index selects every request. Outside coverage mode the cost is one env read.

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/coverage"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// Per line: past these the line is cut and marked truncated (the Go reader's limits, internal/impact).
const (
	covMaxFiles     = 5000
	covMaxFuncs     = 20000
	covMaxLineBytes = 7 << 20 // a longer line is written without its files, truncated (the reader's limit is 8 MiB)
	covMaxPathBytes = 512
	covMaxFileBytes = 1 << 20 // larger sources are left out (parsing them costs too much)
	// Finding the app's modules (go.mod files) under the root is bounded.
	covMaxModuleDirs  = 5000
	covMaxModuleDepth = 6
)

// goroutineProfile is runtime.GoroutineProfile; tests start goroutines between its calls.
var goroutineProfile = runtime.GoroutineProfile

// covMaxStackRecords is how many goroutines' stacks a take reads (64 MiB of records); past it the take is cut.
var covMaxStackRecords = 1 << 18

type covLine struct {
	V          int          `json:"v"`
	Kind       string       `json:"kind,omitempty"`
	ExchangeID string       `json:"exchange_id,omitempty"`
	Files      []covFileOut `json:"files"`
	Truncated  bool         `json:"truncated,omitempty"`
	// Why coverage did not start (the startup line only, then truncated with no files): one of covNot*.
	Reason string `json:"reason,omitempty"`
}

// The reasons coverage did not start (the schema's "reason" enum).
const (
	covNotCoverBuild = "no_cover_build" // built without -cover (or Init ran before main)
	covNotAtomic     = "not_atomic"     // built with -cover but not -covermode=atomic
	covNotFormat     = "unknown_format" // a coverage meta-data format this SDK does not know
)

type covFileOut struct {
	Path string     `json:"path"`
	Blob string     `json:"blob,omitempty"`
	Fns  []covFnOut `json:"fns"`
}

type covFnOut struct {
	N   string `json:"n"`
	L   [2]int `json:"l"`
	Top bool   `json:"top,omitempty"`
}

// covSource is one app file the SDK tied to its bytes on disk.
type covSource struct {
	rel, blob string
	owners    []covOwner // [0] is the module's own code; then declarations and literals in document order
	starts    []int      // each line's first byte
	size      int
	// How stack traces name it: the meta-data's import path form (module + "/" + modRel), as -trimpath builds
	// print it, or the absolute path the meta-data gave (abs); other builds print the build directory's path,
	// matched by its modRel suffix.
	module, modRel, abs string
}

// covOwner is a function of a source file: a func declaration or literal with a body, or the module.
type covOwner struct {
	name        string
	first, last int  // the extent's lines (design A6): the func keyword's line to the closing brace's
	lo, hi      int  // the body braces' offsets (the module: the whole file)
	parent      int  // the enclosing owner (-1 for the module)
	lit, init   bool // a func literal; a package init function (reported as module code)
}

// covFuncMap ties a meta-data function's units (counters) to their owners; src nil: not an app file.
type covFuncMap struct {
	src   *covSource
	owner []int32
}

type covPrev struct {
	gen uint32
	ctr []uint32
}

// covOut is the coverage file (an *os.File; a test makes writes fail half-way).
type covOut interface {
	Write([]byte) (int, error)
	Stat() (os.FileInfo, error)
	Truncate(int64) error
	Close() error
}

type covState struct {
	mu             sync.Mutex
	f              covOut
	root           string
	meta           *covMeta
	funcs          [][]covFuncMap // [package][function]
	sources        []*covSource   // every app file tied to disk, for the startup line
	prev           map[uint64]*covPrev
	gen            uint32
	buf            bytes.Buffer
	startupWritten bool
	replayed       bool // the first replayed exchange has ended: what runs outside one is idle code from here on
	inflight       int
	overlap        bool
	closed         bool
	warned         map[string]bool
	warnedEmpty    bool
	modules        map[string]string // module path -> its directory under the root ("" when two declare it)
	// Work the SDK cannot see (child processes): the period that starts at a take is truncated when a child runs
	// at that take; the one that ends there when a child ran at its start, runs now, or was reaped during it.
	blind      blindCheck
	busyBefore bool
	warnedBusy bool
	// App functions on a goroutine's stack at a take: their blocks were entered earlier, and the rest of them runs
	// in the period that starts, so they count there too (as the Python SDK counts frames on any thread's stack).
	carry    map[*covSource]map[int32]bool
	cutAt    bool                  // the stacks were too large to read at the last take
	stackSrc map[string]*covSource // a stack trace's file name -> its source (nil: not an app file)
	pcOwners map[uintptr]pcHit     // a stack's program counter -> the app functions it lies in
	recs     []runtime.StackRecord // the goroutine profile, reused
}

// startCoverage starts coverage mode; nil when it could not start (a warning says why).
func startCoverage(dir, root string) *covState {
	c := &covState{prev: map[uint64]*covPrev{}, warned: map[string]bool{}, blind: newBlindCheck()}
	var err error
	if root == "" {
		root, err = os.Getwd()
	}
	if err == nil {
		root, err = filepath.Abs(root)
	}
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		log.Printf("[fidiba] coverage: stopped (the app root: %v)", err)
		return nil
	}
	c.root = root
	c.stackSrc = map[string]*covSource{}
	c.pcOwners = map[uintptr]pcHit{}
	// Opened before reading the meta-data, so a binary built without -cover still writes its truncated startup line.
	f, err := openCoverageFile(filepath.Join(dir, fmt.Sprintf("coverage-%d.jsonl", os.Getpid())))
	if err != nil {
		log.Printf("[fidiba] coverage: stopped (%v)", err)
		return nil
	}
	c.f = f
	if reason, why := c.loadMeta(); why != "" {
		log.Printf("[fidiba] coverage: not started: %s; every request is replayed", why)
		if err := c.write(covLine{V: 1, Kind: "startup", Files: []covFileOut{}, Truncated: true, Reason: reason}); err != nil {
			log.Printf("[fidiba] coverage: stopped (%v)", err)
		}
		c.shut()
		return nil
	}
	c.resolve()
	return c
}

// loadMeta reads the binary's coverage meta-data; it says why coverage cannot run without it (a covNot* reason
// and a message).
func (c *covState) loadMeta() (string, string) {
	var b bytes.Buffer
	if err := coverage.WriteMeta(&b); err != nil {
		return covNotCoverBuild, "the binary was not built with -cover -covermode=atomic (or Init ran before main)"
	}
	m, err := decodeCovMeta(b.Bytes())
	if err != nil {
		return covNotFormat, "the binary's coverage meta-data is in a format this SDK does not know"
	}
	if m.mode != covModeAtomic || m.gran != covGranPerBlock {
		return covNotAtomic, "the binary was built without -covermode=atomic"
	}
	c.meta = m
	return "", ""
}

// resolve ties every meta-data function to the app's files on disk, once: a file under the root whose source
// parses and agrees with the meta-data (each function's blocks inside the declaration of that name).
func (c *covState) resolve() {
	type key struct{ module, file string }
	type use struct{ pkg, fn int }
	byFile := map[key][]use{}
	var order []key
	c.funcs = make([][]covFuncMap, len(c.meta.pkgs))
	for p := range c.meta.pkgs {
		c.funcs[p] = make([]covFuncMap, len(c.meta.pkgs[p].funcs))
		for f, fn := range c.meta.pkgs[p].funcs {
			k := key{c.meta.pkgs[p].module, fn.file}
			if _, ok := byFile[k]; !ok {
				order = append(order, k)
			}
			byFile[k] = append(byFile[k], use{p, f})
		}
	}
	seen := map[string]*covSource{}
	for _, k := range order {
		disk := c.diskPath(k.module, k.file)
		if disk == "" {
			continue
		}
		src, known := seen[disk]
		if !known {
			src = c.source(disk)
			seen[disk] = src
			if src != nil {
				if k.module != "" && strings.HasPrefix(k.file, k.module+"/") {
					src.module, src.modRel = k.module, k.file[len(k.module)+1:]
				} else {
					src.abs = k.file
				}
				c.sources = append(c.sources, src)
			}
		}
		if src == nil {
			continue
		}
		maps := make([]covFuncMap, 0, len(byFile[k]))
		ok := true
		for _, u := range byFile[k] {
			m, good := src.units(&c.meta.pkgs[u.pkg].funcs[u.fn])
			if !good {
				ok = false
				break
			}
			maps = append(maps, m)
		}
		if !ok {
			c.leftOut(src.rel, "the file on disk is not the one the binary was built from")
			c.dropSource(src)
			continue
		}
		for i, u := range byFile[k] {
			c.funcs[u.pkg][u.fn] = maps[i]
		}
	}
}

func (c *covState) dropSource(src *covSource) {
	for i, s := range c.sources {
		if s == src {
			c.sources = append(c.sources[:i], c.sources[i+1:]...)
			break
		}
	}
	for p := range c.funcs {
		for f := range c.funcs[p] {
			if c.funcs[p][f].src == src {
				c.funcs[p][f] = covFuncMap{}
			}
		}
	}
}

// diskPath is where a meta-data source file is: the meta-data names it by its package's import path, which the
// module's go.mod (found under the root) ties to a directory; an absolute name (no module) is used as is.
func (c *covState) diskPath(module, file string) string {
	if module != "" && strings.HasPrefix(file, module+"/") {
		dir := c.moduleDir(module)
		if dir == "" {
			return "" // a dependency (or a module declared twice, warned once)
		}
		return filepath.Join(dir, filepath.FromSlash(file[len(module)+1:]))
	}
	if filepath.IsAbs(file) {
		return file
	}
	return ""
}

// moduleDir finds the directory of a module under the root by its go.mod (bounded: depth, directories).
func (c *covState) moduleDir(module string) string {
	if c.modules == nil {
		c.modules = map[string]string{}
		type dir struct {
			path  string
			depth int
		}
		queue := []dir{{c.root, 0}}
		for n := 0; len(queue) > 0 && n < covMaxModuleDirs; n++ {
			d := queue[0]
			queue = queue[1:]
			if b, err := os.ReadFile(filepath.Join(d.path, "go.mod")); err == nil {
				if mp := modulePath(b); mp != "" {
					if prev, dup := c.modules[mp]; dup && prev != d.path {
						c.modules[mp] = ""
						log.Printf("[fidiba] coverage: two go.mod files under the app root declare %s; its files are left out", mp)
					} else if !dup {
						c.modules[mp] = d.path
					}
				}
			}
			if d.depth >= covMaxModuleDepth {
				continue
			}
			ents, err := os.ReadDir(d.path)
			if err != nil {
				continue
			}
			for _, e := range ents {
				name := e.Name()
				if !e.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
					name == "vendor" || name == "testdata" || name == "node_modules" {
					continue
				}
				queue = append(queue, dir{filepath.Join(d.path, name), d.depth + 1})
			}
		}
	}
	return c.modules[module]
}

// modulePath is the module path a go.mod declares ("" when it declares none).
func modulePath(gomod []byte) string {
	for _, line := range strings.Split(string(gomod), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if rest, ok := strings.CutPrefix(line, "module"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '"') {
			return strings.Trim(strings.TrimSpace(rest), "\"`")
		}
	}
	return ""
}

// source reads and parses one file under the root; nil when it is not the app's or cannot be tied to its lines
// (warned once per reason).
func (c *covState) source(disk string) *covSource {
	real, err := filepath.EvalSymlinks(disk)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if r, err := filepath.Rel(c.root, disk); err == nil && !strings.HasPrefix(r, "..") {
				c.leftOut(filepath.ToSlash(r), "the source is not on disk")
			}
		}
		return nil
	}
	r, err := filepath.Rel(c.root, real)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return nil // outside the root: not the app's own code
	}
	rel := filepath.ToSlash(r)
	for _, seg := range strings.Split(rel, "/") {
		if seg == "vendor" {
			return nil // a dependency
		}
	}
	if len(rel) > covMaxPathBytes || strings.ContainsAny(rel, "\\\x00\n") {
		c.leftOut(rel[:min(len(rel), 80)], "a path over 512 bytes or with characters the index refuses")
		return nil
	}
	st, err := os.Stat(real)
	switch {
	case err != nil || !st.Mode().IsRegular():
		c.leftOut(rel, "not a readable regular file")
		return nil
	case st.Size() > covMaxFileBytes:
		c.leftOut(rel, "over 1 MiB")
		return nil
	}
	b, err := os.ReadFile(real)
	if err != nil || len(b) > covMaxFileBytes {
		c.leftOut(rel, "not a readable regular file")
		return nil
	}
	src, why := parseCovSource(b)
	if why != "" {
		c.leftOut(rel, why)
		return nil
	}
	src.rel = rel
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	src.blob = hex.EncodeToString(h.Sum(nil))
	return src
}

// parseCovSource lists a Go file's functions (its owners); why is set when its lines cannot be trusted.
func parseCovSource(b []byte) (*covSource, string) {
	if !utf8.Valid(b) {
		return nil, "the file is not valid UTF-8"
	}
	// A line directive makes the toolchain's positions name other lines (or files) than the bytes on disk.
	if bytes.Contains(b, []byte("//line ")) || bytes.Contains(b, []byte("/*line ")) {
		return nil, "the file has a //line directive"
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", b, parser.SkipObjectResolution)
	if err != nil {
		return nil, "the file does not parse"
	}
	tf := fset.File(f.Pos())
	starts := []int{0}
	for i, c := range b {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	return &covSource{owners: goOwners(tf, f, len(b), lineCount(b)), starts: starts, size: len(b)}, ""
}

func lineCount(b []byte) int {
	n := bytes.Count(b, []byte("\n"))
	if len(b) > 0 && b[len(b)-1] != '\n' {
		n++
	}
	return max(n, 1)
}

// goOwners lists the module and every func declaration (with a body) and literal of a file, in document order,
// each with its enclosing owner. A literal is named like the runtime names closures (f.func1, f.func1.1,
// glob..func1 at package level), for diagnostics only. The impact parser (internal/impact, goStructure) takes the
// same extents from the same parser: sdks/spec/vectors/coverage/extents.go pins both.
func goOwners(tf *token.File, f *ast.File, size, lines int) []covOwner {
	owners := []covOwner{{name: "", first: 1, last: lines, lo: -1, hi: size + 1, parent: -1}}
	kids := map[int]int{} // literals counted per owner
	var pushed []bool     // per node on the walk: whether it made an owner
	cur := []int{0}
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			if pushed[len(pushed)-1] {
				cur = cur[:len(cur)-1]
			}
			pushed = pushed[:len(pushed)-1]
			return false
		}
		parent := cur[len(cur)-1]
		var o covOwner
		var body *ast.BlockStmt
		switch x := n.(type) {
		case *ast.FuncDecl:
			body = x.Body
			o = covOwner{name: goFuncName(x), init: x.Recv == nil && x.Name.Name == "init"}
		case *ast.FuncLit:
			body = x.Body
			kids[parent]++
			switch {
			case parent == 0:
				o.name = fmt.Sprintf("glob..func%d", kids[parent])
			case owners[parent].lit:
				o.name = fmt.Sprintf("%s.%d", owners[parent].name, kids[parent])
			default:
				o.name = fmt.Sprintf("%s.func%d", owners[parent].name, kids[parent])
			}
			o.lit = true
		}
		if body == nil {
			pushed = append(pushed, false)
			return true
		}
		o.first, o.last = tf.Line(n.Pos()), tf.Line(body.Rbrace)
		o.lo, o.hi = tf.Offset(body.Lbrace), tf.Offset(body.Rbrace)
		o.parent = parent
		owners = append(owners, o)
		cur = append(cur, len(owners)-1)
		pushed = append(pushed, true)
		return true
	})
	return owners
}

// goFuncName is a declaration's name as the coverage meta-data gives it: F, T.M, *T.M; a method of a generic type
// is just M.
func goFuncName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t, star := d.Recv.List[0].Type, ""
	for {
		switch x := t.(type) {
		case *ast.ParenExpr:
			t = x.X
			continue
		case *ast.StarExpr:
			star, t = "*", x.X
			continue
		}
		break
	}
	if id, ok := t.(*ast.Ident); ok {
		return star + id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// innermost is the owner whose body holds offset off (0: the module). Both braces are the body's: Go 1.26 starts
// a body's first unit at its opening brace (and a block's at the block's brace), 1.27 at the first statement, and
// both start an empty body's unit at its closing brace (`func f() {}`, `func() {}`).
func (s *covSource) innermost(off int) int {
	i := sort.Search(len(s.owners), func(i int) bool { return s.owners[i].lo > off }) - 1
	for i > 0 && !(s.owners[i].lo <= off && off <= s.owners[i].hi) {
		i = s.owners[i].parent
	}
	return max(i, 0)
}

// outermost is the declaration or package-level literal holding owner i.
func (s *covSource) outermost(i int) int {
	for i > 0 && s.owners[i].parent > 0 {
		i = s.owners[i].parent
	}
	return i
}

// units ties a meta-data function's units to owners, checking they agree: a declaration's units lie in the
// declaration of that name (or literals in it), a literal's in a literal. ok is false when they do not.
func (s *covSource) units(fn *covFunc) (covFuncMap, bool) {
	m := covFuncMap{src: s, owner: make([]int32, len(fn.units))}
	decl := -1
	for i, u := range fn.units {
		off, ok := s.offset(u.stLine, u.stCol)
		if !ok {
			return m, false
		}
		in := s.innermost(off)
		if in == 0 {
			return m, false // a block outside every function body
		}
		if fn.lit {
			if !s.owners[in].lit {
				return m, false
			}
		} else {
			out := s.outermost(in)
			o := s.owners[out]
			if o.lit || (decl >= 0 && out != decl) || (fn.name != o.name && fn.name != lastDot(o.name)) {
				return m, false
			}
			decl = out
		}
		if s.owners[in].init {
			in = 0 // a package init function is the module's code
		}
		m.owner[i] = int32(in)
	}
	return m, true
}

func lastDot(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// offset is the byte offset of a unit's 1-based line and byte column (go/token's, as the owners' offsets).
func (s *covSource) offset(line, col uint32) (int, bool) {
	if line < 1 || col < 1 || uint64(line) > uint64(len(s.starts)) {
		return 0, false
	}
	off := s.starts[line-1] + int(col) - 1
	if off > s.size {
		return 0, false
	}
	return off, true
}

// begin is called when a replayed request starts: what ran before it is startup or idle code (between).
func (c *covState) begin() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.inflight > 0 {
		// Another exchange is in flight: what runs from here is both of theirs, and both are truncated (selected by
		// every change). No take: the next end take credits it to a truncated exchange.
		c.overlap = true
		c.inflight++
		return
	}
	files, truncated, err := c.take()
	if err == nil {
		switch {
		case !c.startupWritten:
			c.startupWritten = true
			err = c.write(covLine{V: 1, Kind: "startup", Files: files, Truncated: truncated})
		case len(files) > 0 || truncated:
			err = c.write(covLine{V: 1, Kind: c.between(), Files: files, Truncated: truncated})
		}
	}
	if err != nil {
		c.fail(err)
		return
	}
	c.inflight++
}

// between is the kind of a line for code run outside a replayed exchange. Until the first one has ended it is startup
// code, which every request depends on: the health check often does an app's first-use setup. Not when requests
// overlapped, as part of it is theirs.
func (c *covState) between() string {
	if c.replayed || c.overlap {
		return "idle"
	}
	return "startup"
}

// end is called when the request's handler is done: what ran since begin is the exchange's (startup or idle
// code when the request had no exchange id).
func (c *covState) end(exchangeID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	files, truncated, err := c.take()
	if err == nil {
		t := truncated || c.overlap
		if exchangeID != "" {
			c.replayed = true
			err = c.write(covLine{V: 1, ExchangeID: exchangeID, Files: files, Truncated: t})
			if len(c.sources) == 0 && !c.warnedEmpty {
				c.warnedEmpty = true
				log.Printf("[fidiba] coverage: no file of the app under %s is known; check FIDIBA_APP_ROOT", c.root)
			}
		} else if len(files) > 0 || t {
			err = c.write(covLine{V: 1, Kind: c.between(), Files: files, Truncated: t})
		}
	}
	if err != nil {
		c.fail(err)
		return
	}
	c.inflight = max(0, c.inflight-1)
	if c.inflight == 0 {
		c.overlap = false
	}
}

// close writes the last idle line (Shutdown: a clean exit) and stops.
func (c *covState) close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.startupWritten {
		if files, truncated, err := c.take(); err == nil && (len(files) > 0 || truncated) {
			_ = c.write(covLine{V: 1, Kind: c.between(), Files: files, Truncated: truncated})
		}
	}
	c.shut()
}

// fail stops coverage for good: later exchanges get no line, which the index treats as "always selected".
func (c *covState) fail(err error) {
	log.Printf("[fidiba] coverage: stopped (%v)", err)
	c.shut()
}

func (c *covState) shut() {
	c.closed = true
	if c.f != nil {
		_ = c.f.Close()
		c.f = nil
	}
}

// take reads the counters and returns the functions that ran since the last take, by file; the startup take
// adds every app file's module code (Go initialises every package before main).
func (c *covState) take() ([]covFileOut, bool, error) {
	c.buf.Reset()
	if err := coverage.WriteCounters(&c.buf); err != nil {
		return nil, false, err
	}
	c.gen++
	ran := c.carry
	if ran == nil {
		ran = map[*covSource]map[int32]bool{}
	}
	mark := func(s *covSource, o int32) {
		if ran[s] == nil {
			ran[s] = map[int32]bool{}
		}
		ran[s][o] = true
	}
	err := decodeCovCounters(c.buf.Bytes(), c.meta, func(pkg, fun uint32, ctrs []uint32) {
		k := uint64(pkg)<<32 | uint64(fun)
		p := c.prev[k]
		if p == nil {
			p = &covPrev{}
			c.prev[k] = p
		}
		p.gen = c.gen
		fm := c.funcs[pkg][fun]
		for i, v := range ctrs {
			if v == 0 || (i < len(p.ctr) && p.ctr[i] == v) {
				continue // did not run (a counter the app cleared is 0)
			}
			if fm.src != nil {
				mark(fm.src, fm.owner[i])
			}
		}
		p.ctr = append(p.ctr[:0], ctrs...)
	})
	if err != nil {
		return nil, false, err
	}
	for k, p := range c.prev {
		if p.gen != c.gen {
			delete(c.prev, k) // all its counters are 0 again
		}
	}
	if !c.startupWritten {
		for _, s := range c.sources {
			mark(s, 0)
		}
	}
	truncated := c.blindWork()
	var cut bool
	c.carry, cut = c.onStacks()
	truncated = truncated || cut || c.cutAt // stacks unread at either end of the period
	c.cutAt = cut
	files := make([]covFileOut, 0, len(ran))
	for s, owners := range ran {
		f := covFileOut{Path: s.rel, Blob: s.blob, Fns: make([]covFnOut, 0, len(owners))}
		for o := range owners {
			ow := s.owners[o]
			f.Fns = append(f.Fns, covFnOut{N: ow.name, L: [2]int{ow.first, ow.last}, Top: o == 0})
		}
		sort.Slice(f.Fns, func(a, b int) bool {
			if f.Fns[a].L != f.Fns[b].L {
				return f.Fns[a].L[0] < f.Fns[b].L[0] || (f.Fns[a].L[0] == f.Fns[b].L[0] && f.Fns[a].L[1] > f.Fns[b].L[1])
			}
			return f.Fns[a].N < f.Fns[b].N
		})
		files = append(files, f)
	}
	sort.Slice(files, func(a, b int) bool { return files[a].Path < files[b].Path })
	if len(files) > covMaxFiles {
		files, truncated = files[:covMaxFiles], true
	}
	total := 0
	for i := range files {
		if total+len(files[i].Fns) > covMaxFuncs {
			files[i].Fns = files[i].Fns[:covMaxFuncs-total]
			files, truncated = files[:i+1], true
			break
		}
		total += len(files[i].Fns)
	}
	return files, truncated, nil
}

// onStacks lists the app functions on any goroutine's stack now (the goroutine profile: running frames only, not
// the creators of goroutines); cut is set when a stack could not be read whole (too many goroutines, or a record
// that fills the profile's frame limit and so may have lost outer frames), which truncates the period ending and
// the one starting. Each frame's owners are cached by its program counter, so a take costs about a microsecond per
// goroutine (runtime.Stack's text grew with the goroutine count: 0.35 to 2 s a take at 10,000).
func (c *covState) onStacks() (map[*covSource]map[int32]bool, bool) {
	out := map[*covSource]map[int32]bool{}
	n, _ := goroutineProfile(nil)
	var ok bool
	for try := 0; ; try++ {
		want := n + n/4 + 16 // goroutines start between the two calls
		if want > covMaxStackRecords || try == 4 {
			return out, true
		}
		if cap(c.recs) < want {
			c.recs = make([]runtime.StackRecord, want)
		}
		if n, ok = goroutineProfile(c.recs[:cap(c.recs)]); ok {
			break
		}
	}
	cut := false
	for i := range c.recs[:n] {
		r := &c.recs[i]
		if r.Stack0[len(r.Stack0)-1] != 0 {
			cut = true // the frame limit: outer frames (an app handler under a deep library call) may be missing
		}
		for _, pc := range r.Stack() {
			hit, ok := c.pcOwners[pc]
			if !ok {
				hit = c.frameOwners(pc)
				if len(c.pcOwners) < 100_000 {
					c.pcOwners[pc] = hit
				}
			}
			for _, o := range hit.owners {
				if out[hit.src] == nil {
					out[hit.src] = map[int32]bool{}
				}
				out[hit.src][o] = true
			}
		}
	}
	return out, cut
}

// pcHit is the app functions a program counter of a stack lies in (src nil: none).
type pcHit struct {
	src    *covSource
	owners []int32
}

// frameOwners resolves one stack record entry (a logical frame: the profile gives inlined calls their own entries).
func (c *covState) frameOwners(pc uintptr) pcHit {
	f, _ := runtime.CallersFrames([]uintptr{pc}).Next()
	if f.File == "" || f.Line <= 0 {
		return pcHit{}
	}
	src := c.traceSource(f.File)
	if src == nil {
		return pcHit{}
	}
	return pcHit{src: src, owners: src.ownersAt(f.Line)}
}

// traceSource is the app source a stack trace's file name is (nil: none), cached: the exact names first, then the
// longest module-relative suffix (a wrong match only credits a function with more periods, which widens).
func (c *covState) traceSource(name string) *covSource {
	if s, ok := c.stackSrc[name]; ok {
		return s
	}
	var found *covSource
	best, tie := 0, false
	slash := filepath.ToSlash(name)
	suffixOK := !notAppFrame(slash)
	for _, s := range c.sources {
		if slash == s.module+"/"+s.modRel || (s.abs != "" && name == s.abs) || name == filepath.Join(c.root, filepath.FromSlash(s.rel)) {
			found, tie = s, false
			break
		}
		if s.modRel != "" && suffixOK && strings.HasSuffix(slash, "/"+s.modRel) {
			switch {
			case len(s.modRel) > best:
				found, best, tie = s, len(s.modRel), false
			case len(s.modRel) == best:
				tie = true
			}
		}
	}
	if tie {
		found = nil
	}
	if len(c.stackSrc) < 100_000 {
		c.stackSrc[name] = found
	}
	return found
}

// goRoot is the toolchain the binary was built with ("" when built with -trimpath).
var goRoot = filepath.ToSlash(runtime.GOROOT()) //nolint:staticcheck // the build-time root is what traces print

// modCacheVersion reports a module cache path segment, "@v" and a full semantic version (v1.10.0,
// v0.0.1-go1.26.0...): an app directory named like api@v2 is still the app's.
func modCacheVersion(slash string) bool {
	for i := 0; ; {
		j := strings.Index(slash[i:], "@v")
		if j < 0 {
			return false
		}
		rest := slash[i+j+2:]
		dots := 0
		k := 0
		for k < len(rest) && (rest[k] >= '0' && rest[k] <= '9' || rest[k] == '.' && k > 0 && rest[k-1] != '.') {
			if rest[k] == '.' {
				dots++
			}
			k++
		}
		if dots >= 2 && k > 0 && rest[k-1] != '.' {
			return true
		}
		i += j + 2
	}
}

// notAppFrame says a stack trace's file name is surely not the app's, so a suffix must not tie it to an app file:
// the standard library (under the toolchain's root, or named by import path, whose first element has no dot, as
// -trimpath builds print it; vendor/... too), the module cache (its directories are module@version, under
// $GOMODCACHE or, with -trimpath, alone) and vendored code.
func notAppFrame(slash string) bool {
	if goRoot != "" && strings.HasPrefix(slash, strings.TrimSuffix(goRoot, "/")+"/") {
		return true
	}
	if modCacheVersion(slash) || strings.Contains(slash, "/vendor/") { // module@vX.Y.Z: the module cache's
		return true
	}
	if !strings.HasPrefix(slash, "/") && !(len(slash) > 2 && slash[1] == ':') { // a relative (import path) name
		first, _, _ := strings.Cut(slash, "/")
		return !strings.Contains(first, ".")
	}
	return false
}

// ownersAt lists the innermost functions whose extent holds a line (several when literals share it, and both a
// literal and its encloser on the literal's first line); module code
// and init functions are left out (they only run at startup).
func (s *covSource) ownersAt(line int) []int32 {
	var out []int32
	for i := 1; i < len(s.owners); i++ {
		o := s.owners[i]
		if o.first > line || line > o.last {
			continue
		}
		// A literal holding the line makes the line its own, except its first line: there the enclosing function
		// may be the one running (blocked in a call that takes the literal, `wg.Go(func() {`), so both are credited.
		inner := false
		for j := i + 1; j < len(s.owners) && s.owners[j].lo < o.hi; j++ {
			if s.owners[j].first < line && line <= s.owners[j].last {
				inner = true
				break
			}
		}
		if !inner && !o.init {
			out = append(out, int32(i))
		}
	}
	return out
}

// blindWork reports work this process cannot see in the period that ends now (a child process that ran at its
// start, runs now or was reaped during it: what a child runs is never guessed at), warning once.
func (c *covState) blindWork() bool {
	live, reaped := c.blind.check()
	busy := c.busyBefore || live || reaped
	c.busyBefore = live
	if busy && !c.warnedBusy {
		c.warnedBusy = true
		log.Printf("[fidiba] coverage: lines are truncated while work the SDK cannot see runs (first: a child process)")
	}
	return busy
}

// leftOut warns once per reason about a file the index will not know (every change to it selects every request).
func (c *covState) leftOut(rel, why string) {
	if c.warned[why] {
		return
	}
	c.warned[why] = true
	log.Printf("[fidiba] coverage: left out %s (%s); changes to such files select every request", rel, why)
}

func (c *covState) write(l covLine) error {
	if l.Files == nil {
		l.Files = []covFileOut{}
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if len(b)+1 > covMaxLineBytes {
		l.Files, l.Truncated = []covFileOut{}, true
		if b, err = json.Marshal(l); err != nil {
			return err
		}
	}
	b = append(b, '\n')
	st, err := c.f.Stat()
	if err != nil {
		return err
	}
	if _, err := c.f.Write(b); err != nil {
		_ = c.f.Truncate(st.Size()) // never leave half a line: the reader would reject the whole file
		return err
	}
	return nil
}

// openCoverageFile opens the output for appending, never through a symlink, mode 0600; a torn last line (a killed
// process whose pid was reused) is ended first.
func openCoverageFile(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_APPEND|os.O_CREATE|oNoFollow, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("the coverage file is not a regular file")
	}
	if err == nil && st.Size() > 0 {
		last := make([]byte, 1)
		if _, err = f.ReadAt(last, st.Size()-1); err == nil && last[0] != '\n' {
			_, err = f.Write([]byte("\n"))
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
