package fidiba

// Which column each parameter of an SQL statement is a value of (sdks/spec/algorithms.md 8.1, "SQL parameters").

import (
	"cmp"
	"crypto/sha256"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// How a value reaches its column: as it is, through a function, or through one that hashes or encrypts it.
const (
	sqlPlain = iota
	sqlChanged
	sqlHashed
)

// sqlParam is a column that a placeholder is given to, and the row it stands in, from 1, of an INSERT or a list. Row 0 is
// anywhere else. A value that is only hashed has no column.
type sqlParam struct {
	column string
	row    int
	level  int
	// unnested reports whether it gets a list of the column's values, each of a row of its own: UNNEST($1, $2).
	unnested bool
}

// statementColumns has the columns of each placeholder, by its place or its name, a row's before a comparison's.
type statementColumns struct {
	positional map[int][]sqlParam // a map since "$100000000" can be text of the app's
	named      map[string][]sqlParam
	// lists has the columns of the values that one placeholder stands for: VALUES ?.
	lists map[int][]string
	// copied has the columns of a COPY, whose parameters are the rows that it loads.
	copied []string
}

const (
	// placeholderSrc: "?1" is SQLite's. "??" is a name's (MySQL in Node), and one placeholder. "%b" and "%t" are psycopg's.
	placeholderSrc = `([$?](\d+)|\?\??|%[sbt]\b|%\((\w+)\)s|:(\w+))`
	// columnSrc is a column's name: in quotes as Postgres, MySQL and SQL Server write them, or without, in
	// the letters of any language. No digit can stand before one without: see readComparisons.
	columnSrc = "(?:\"([^\"]{1,128})\"|`([^`]{1,128})`|\\[([^\\]\\[]{1,128})\\]|([A-Za-z_\\x{80}-\\x{10ffff}][\\w\\x{80}-\\x{10ffff}]*))"
	// rowsSrc is where rows of values start: the "(" of the first, or one placeholder for all of them (MySQL in Node,
	// psycopg2).
	rowsSrc = `(?:\brow~*)?(\(|\?|%s)`
	textSrc = "`[^`]*`" + `|\$\$[^$]*\$\$|--[^\n]*|/\*(?s:.*?)(?:\*/|\z)`
)

func sqlRegexp(src string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(src, "~", ws))
}

var (
	// colOpRe is a column, an operator and a placeholder. The column can be in a function with a cast (UPPER("email"::text)
	// = ...), the placeholder in some more: crypt($1, ...), ANY($1), IN ($1, ...); and what a name is searched for by can
	// have a "%" before it: LIKE CONCAT('%', ?, '%'), LIKE '%' || $1.
	colOpRe = sqlRegexp(`(?i)` + columnSrc +
		`(?:::[a-z_]\w{0,63})?(~*\))?~*(=|<>|!=|<=|>=|<|>|\b(?:not~+)?(?:i?like|in)\b)~*` +
		`((?:(?:[a-z_][\w.]{0,63}~*)?\(~*){0,3})('%{0,2}'~*(?:,|\|\|)~*)?` + placeholderSrc)
	// nextItem is the next placeholder of a list, after a cast of the one before.
	nextItem = sqlRegexp(`^(?:::[A-Za-z_][\w ]{0,63})?~*,~*` + placeholderSrc)
	// insertRe reads the columns of an INSERT, up to its rows, or to the lists that Django gives of each column's values.
	// nextRow is what stands between two rows.
	insertRe = sqlRegexp(`(?i)\b(?:insert(?:~+(?:ignore|or~+[a-z]+))?|replace|upsert)~+into~+[^()]{1,256}\(([^()]*)\)~*` +
		`(?:overriding~+[a-z]+~+value~*)?(?:values|(select~+\*~+from~+unnest))~*` + rowsSrc)
	nextRow = sqlRegexp(`(?i)^~*,~*` + rowsSrc)
	// argumentsRe is the start of a function's arguments, of which there are more than one.
	argumentsRe = regexp.MustCompile(`^\((?:[^(),]|\([^()]*\))*,`)
	copyRe      = sqlRegexp(`(?i)^~*copy~+[^()]{1,256}\(([^()]*)\)~*from~+stdin\b`)
	// rowOpRe is columns that rows are compared with, or set to: (last_name, id) > ($1, $2), (a, b) IN ((?, ?), (?, ?)).
	// What stands before them is a function's name or a word of SQL.
	rowOpRe = sqlRegexp(`(?i)(?:(\b[a-z_]\w*)~*)?\(([^()]*)\)~*` +
		`(?:(?:=|<>|!=|<=|>=|<|>)~*|(\b(?:not~+)?in\b)~*(?:\(~*(?:values~*)?)?)` + rowsSrc)
	subquery = sqlRegexp(`(?i)^\(~*(?:select|with)\b`)

	functionRe = sqlRegexp(`([A-Za-z_]\w*)~*\(`)
	// noFunction has the words that can stand before a "(" and are no function's name, or one of what leaves a value as it
	// is.
	noFunction = toSet(`all and any array as between by case cast distinct else except exists filter from having ilike in
		intersect is join lateral like limit materialized not offset on or over regexp returning rlike row select set some
		then union using values when where with xor`)
	hashesRe = regexp.MustCompile(`(?i)crypt|digest|hashbytes|hmac|md5|password|sha\d|^sha$`)
)

// The two ways to read the texts, quoted names and comments of a statement, in which no placeholder stands.
const (
	standardSQL = iota
	mySQL
)

var (
	// textSrcs: in standard SQL '\' is a whole text. In MySQL a "\" escapes what follows it, and a "#" starts a comment,
	// unless it starts an operator of Postgres (#>, #-).
	textSrcs = [2]string{
		`'[^']*'|"[^"]*"|` + textSrc,
		`'[^'\\]*(?:\\(?s:.)[^'\\]*)*'|"[^"\\]*(?:\\(?s:.)[^"\\]*)*"|#(?:\n|[^>\n-][^\n]*)|` + textSrc,
	}
	// leftOver is what is left of a text that was not read right. A text that MySQL's way finds no end of takes all that
	// follows: looked for again at each quote in it, the end would take quadratic time.
	leftOver = [2]string{"['\"`\\\\]", "(['\"](?s:.*))|[`\\\\#]"}
	// sqlTokens: its last groups are a function's name and MySQL's left-over text. "::text" is a cast, and no placeholder
	// ":text".
	sqlTokens = [2]*regexp.Regexp{
		sqlRegexp(textSrcs[0] + `|%%|::|` + placeholderSrc + `|\b([A-Za-z_]\w*)~*\(|[()\[\],]|` + leftOver[0]),
		sqlRegexp(textSrcs[1] + `|%%|::|` + placeholderSrc + `|\b([A-Za-z_]\w*)~*\(|[()\[\],]|` + leftOver[1]),
	}
	marksRe      = regexp.MustCompile(`%%|%[sbt]\b|\?\??`)
	numberedRe   = regexp.MustCompile(`[$?][0-9]`)
	unnumberedRe = regexp.MustCompile(`\?|%[sbt]`)
	// quoteMarks are the marks around a column's name.
	quoteMarks = strings.NewReplacer(`"`, "", "`", "", "[", "", "]", "")
	commentsRe = regexp.MustCompile(`--[^\n]*|/\*(?s:.*?)(?:\*/|\z)`)
)

// sqlToken is a bracket, a comma or a placeholder outside of texts.
type sqlToken struct {
	kind byte // '(' is a "[" too, ')' a "]", and '?' any placeholder
	at   int
	// level is what the function of a "(" does with a value; of the others, what the functions around them do.
	level int
	// number or name is a placeholder's.
	number, name string
}

// sqlReading is a statement whose texts were read in one of the two ways.
type sqlReading struct {
	tokens []sqlToken
	// clean reports whether no part of a text was left over.
	clean bool
	// marks has the places of the placeholders without a number or a name: every "%s", or when there is none outside the
	// texts every "?" there. Postgres has an operator "?". A "%s" in a text can be one that psycopg2 fills (INTERVAL '%s
	// days') or a date's ('%H:%i:%s').
	marks []int
	// percents and questions have every "%s" and every "?", also in texts.
	percents, questions []int
}

// submatch is a group of m, the indexes of a match in text.
func submatch(text string, m []int, group int) string {
	if m[2*group] < 0 {
		return ""
	}
	return text[m[2*group]:m[2*group+1]]
}

func readStatement(sql string, way int) sqlReading {
	out := sqlReading{clean: true}
	levels := []int{sqlPlain} // of the brackets that are open
	percent := false
	for _, m := range sqlTokens[way].FindAllStringSubmatchIndex(sql, -1) {
		token, at, level := sql[m[0]:m[1]], m[0], levels[len(levels)-1]
		placeholder, function := submatch(sql, m, 1), submatch(sql, m, 5)
		switch {
		case placeholder != "":
			number, name := submatch(sql, m, 2), cmp.Or(submatch(sql, m, 3), submatch(sql, m, 4))
			out.tokens = append(out.tokens, sqlToken{'?', at, level, number, name})
			if placeholder[0] == '?' && number == "" {
				out.marks = append(out.marks, at)
				out.questions = append(out.questions, at)
			} else if placeholder[0] == '%' && name == "" {
				percent = true
				out.percents = append(out.percents, at)
			}
		case function != "" || token == "(" || token == "[":
			own := sqlPlain
			if function != "" && !noFunction[asciiLower(function)] {
				own = sqlChanged
				if hashesRe.MatchString(function) {
					own = sqlHashed
				}
			}
			out.tokens = append(out.tokens, sqlToken{kind: '(', at: m[1] - 1, level: own})
			levels = append(levels, max(level, own))
		case token == ")" || token == "]":
			out.tokens = append(out.tokens, sqlToken{kind: ')', at: at, level: level})
			if len(levels) > 1 {
				levels = levels[:len(levels)-1]
			}
		case token == ",":
			out.tokens = append(out.tokens, sqlToken{kind: ',', at: at, level: level})
		case len(token) == 1 || way == mySQL && m[12] >= 0:
			out.clean = false
		default:
			for _, in := range marksRe.FindAllStringIndex(token, -1) {
				if mark := token[in[0]:in[1]]; mark[0] == '?' {
					out.questions = append(out.questions, at+in[0])
				} else if mark != "%%" {
					out.percents = append(out.percents, at+in[0])
				}
			}
		}
	}
	if percent {
		out.marks = out.percents
	}
	return out
}

// readSQL reads a statement the way that leaves nothing over and finds as many placeholders as there are values (count, or -1
// for named ones). Else it is the way that does the first, or the second, or the standard one.
//
// MySQL's way goes first, since what it can't read leaves something over, while an apostrophe in a comment after a "#" may not
// in the other. Placeholders with numbers or names are not MySQL's.
func readSQL(sql string, count int) sqlReading {
	numbered := count < 0 || numberedRe.MatchString(sql) || !unnumberedRe.MatchString(sql)
	ways := [2]int{mySQL, standardSQL}
	if numbered {
		ways = [2]int{standardSQL, mySQL}
	}
	var both [2]sqlReading
	for i, way := range ways {
		both[i] = readStatement(sql, way)
		if both[i].clean && (numbered || len(both[i].marks) == count) {
			return both[i]
		}
	}
	best := slices.IndexFunc(both[:], func(r sqlReading) bool { return r.clean })
	if best < 0 {
		best = slices.IndexFunc(both[:], func(r sqlReading) bool { return len(r.marks) == count })
	}
	if best < 0 {
		best = slices.Index(ways[:], standardSQL)
	}
	out := both[best]
	// The formatter of older mysql2 versions also fills a "?" in a text, and psycopg2 a "%s".
	if len(out.percents) == count {
		out.marks = out.percents
	} else if len(out.questions) == count {
		out.marks = out.questions
	}
	return out
}

// columnNames is the columns of a list, without comments, the table's name, quotes and casts. There are none when a
// placeholder names them: INSERT INTO t (??).
func columnNames(list string) []string {
	names := strings.Split(commentsRe.ReplaceAllString(list, ""), ",")
	for i, c := range names {
		c, _, _ = strings.Cut(c, "::")
		if c = strings.Trim(quoteMarks.Replace(c), " \t\n\r\f"); c == "??" {
			return nil
		}
		names[i] = strings.Clone(c[strings.LastIndexByte(c, '.')+1:]) // as a piece it would keep all of the statement in memory
	}
	return names
}

// columnsMax: of a placeholder that is given to more columns, no more are kept.
const columnsMax = 32

func addColumn(known []sqlParam, param sqlParam) []sqlParam {
	// The column that VALUES gave (ON CONFLICT ... SET email = $1) keeps its row.
	if len(known) >= columnsMax || slices.ContainsFunc(known, func(p sqlParam) bool { return normName(p.column) == normName(param.column) }) {
		return known
	}
	return append(known, param)
}

// sqlParamColumns maps the placeholders of a statement to columns. count is how many values a statement without named ones
// has, or -1.
func sqlParamColumns(sql string, count int) statementColumns {
	if m := copyRe.FindStringSubmatch(sql); m != nil {
		return statementColumns{copied: columnNames(m[1])}
	}
	out := statementColumns{positional: map[int][]sqlParam{}, named: map[string][]sqlParam{}, lists: map[int][]string{}}
	reading := readSQL(sql, count)
	tokens := reading.tokens
	order := make(map[int]int, len(reading.marks)) // of the placeholders without a number or a name
	for i, at := range reading.marks {
		order[at] = i
	}
	assign := func(at int, number, name string, param sqlParam) {
		i, ok := order[at]
		if number != "" {
			n, err := strconv.Atoi(number)
			i, ok = n-1, err == nil && n >= 1
		}
		if name != "" {
			out.named[strings.Clone(name)] = addColumn(out.named[name], param) // cloned as in columnNames
		} else if ok {
			out.positional[i] = addColumn(out.positional[i], param)
		}
	}
	for _, t := range tokens {
		if t.kind == '?' && t.level == sqlHashed {
			assign(t.at, t.number, t.name, sqlParam{level: sqlHashed})
		}
	}

	// readRow reads one row, from its "(", and returns where it ends.
	readRow := func(columns []string, start, row int, unnested bool) int {
		first := sort.Search(len(tokens), func(i int) bool { return tokens[i].at >= start })
		if first == len(tokens) || tokens[first].at != start { // in a text
			return start + 1
		}
		var open []int // the levels of the row's brackets
		column := 0
		only := -1 // the one value of the row: a list of all of them (MySQL)
		for _, t := range tokens[first:] {
			switch t.kind {
			case '(':
				level := sqlPlain
				if len(open) > 0 {
					level = max(t.level, open[len(open)-1])
				}
				open = append(open, level)
			case ',':
				if len(open) == 1 {
					column++
				}
			case '?':
				if column >= len(columns) {
					continue
				}
				assign(t.at, t.number, t.name, sqlParam{columns[column], row, open[len(open)-1], unnested})
				only = -1
				if i, ok := order[t.at]; ok {
					only = i
				}
			case ')':
				if open = open[:len(open)-1]; len(open) > 0 {
					continue
				}
				if column == 0 && only >= 0 && len(columns) > 1 {
					out.lists[only] = columns
				}
				return t.at + 1
			}
		}
		return len(sql)
	}
	rows := 0
	// readRows reads the rows of values from at, as many as follow, or the one that columns are compared with, and returns
	// where they end.
	readRows := func(columns []string, at int, many, unnested bool) int {
		for {
			if list, ok := order[at]; ok {
				out.lists[list] = columns
			}
			end := at + 1
			switch sql[at] {
			case '(':
				row := 0
				if many {
					rows++
					row = rows
				}
				end = readRow(columns, at, row, unnested)
			case '%':
				end++
			}
			if !many {
				return end
			}
			next := nextRow.FindStringSubmatchIndex(sql[end:])
			if next == nil {
				return end
			}
			at = end + next[2]
		}
	}
	walked := 0 // up to here there are rows, and texts in them
	for _, insert := range insertRe.FindAllStringSubmatchIndex(sql, -1) {
		if insert[0] < walked {
			continue
		}
		columns, start, unnested := columnNames(submatch(sql, insert, 1)), insert[6], insert[4] >= 0
		if unnested && len(columns) > 1 && !argumentsRe.MatchString(sql[start:]) {
			columns = nil // unnest($1::person[]) gives whole rows, of which no column says anything
		}
		walked = readRows(columns, start, true, unnested)
	}
	walked = 0
	var compared [][2]int
	for _, m := range rowOpRe.FindAllStringSubmatchIndex(sql, -1) {
		columns, start, before := columnNames(submatch(sql, m, 2)), m[8], submatch(sql, m, 1)
		if len(columns) < 2 || m[0] < walked || before != "" && !noFunction[asciiLower(before)] || subquery.MatchString(sql[start:]) {
			continue
		}
		walked = readRows(columns, start, m[6] >= 0, false)
		compared = append(compared, [2]int{m[0], start})
	}

	readComparisons(sql, compared, assign)
	return out
}

// readComparisons gives the placeholders that single columns are compared with or set to: the place, the number and the name of
// each, and its column. rows is from where to where columns stand that rows are compared with, which were read.
func readComparisons(sql string, rows [][2]int, assign func(at int, number, name string, param sqlParam)) {
	for _, m := range colOpRe.FindAllStringSubmatchIndex(sql, -1) {
		for len(rows) > 0 && rows[0][1] <= m[0] {
			rows = rows[1:]
		}
		if len(rows) > 0 && rows[0][0] < m[0] { // the last of those columns
			continue
		}
		if m[0] > 0 && strings.IndexByte("%:)", sql[m[0]-1]) >= 0 { // the end of a placeholder, or a type: data->>%s = %s
			continue
		}
		if m[8] == m[0] && m[0] > 0 && isWordByte(sql[m[0]-1]) { // 1abc
			continue
		}
		param := sqlParam{column: strings.Clone(cmp.Or(submatch(sql, m, 1), submatch(sql, m, 2), submatch(sql, m, 3), submatch(sql, m, 4)))}
		// What is compared with lower(name), or after a "%", is no value of the column as it is.
		if m[10] >= 0 || m[16] >= 0 || slices.ContainsFunc(functionRe.FindAllStringSubmatch(submatch(sql, m, 7), -1), func(f []string) bool { return !noFunction[asciiLower(f[1])] }) {
			param.level = sqlChanged
		}
		// compare: g is the group of the whole placeholder in item, whose text starts at from in sql.
		compare := func(from int, item []int, g int) {
			text := sql[from:]
			assign(from+item[2*g], submatch(text, item, g+1), cmp.Or(submatch(text, item, g+2), submatch(text, item, g+3)), param)
		}
		compare(0, m, 9)
		if !strings.HasSuffix(asciiLower(submatch(sql, m, 6)), "in") {
			continue
		}
		for from := m[1]; ; {
			item := nextItem.FindStringSubmatchIndex(sql[from:])
			if item == nil {
				break
			}
			compare(from, item, 1)
			from += item[1]
		}
	}
}

// The columns of up to 500 statements that were read, all of which are forgotten when there are more: an app has few of
// them, and reading one takes longer than redacting its parameters. By a hash, since a statement can have values written
// into it, which are not to stay in memory.
var (
	statementMu    sync.RWMutex
	statementCache = map[statementKey]statementColumns{}
	cachedParams   int // the placeholders of all in statementCache
)

type statementKey struct {
	hash  [sha256.Size]byte
	count int
}

const (
	statementsMax   = 500
	cachedParamsMax = 20_000
	statementMaxLen = 65_536 // a longer one is read each time
)

// columnsOf is as sqlParamColumns, from memory when it can be.
func columnsOf(sql string, count int) statementColumns {
	if len(sql) > statementMaxLen {
		return sqlParamColumns(sql, count)
	}
	key := statementKey{sha256.Sum256([]byte(sql)), count}
	statementMu.RLock()
	c, ok := statementCache[key]
	statementMu.RUnlock()
	if ok {
		return c
	}
	c = sqlParamColumns(sql, count)
	params := len(c.positional) + len(c.named)
	if params > cachedParamsMax {
		return c
	}
	statementMu.Lock()
	defer statementMu.Unlock()
	if _, ok := statementCache[key]; ok { // read by another goroutine too
		return c
	}
	if len(statementCache) >= statementsMax || cachedParams+params > cachedParamsMax {
		statementCache, cachedParams = map[statementKey]statementColumns{}, 0
	}
	statementCache[key] = c
	cachedParams += params
	return c
}
