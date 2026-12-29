package fidiba

// Connection setup statements in replay (spec/algorithms.md 2.6): what drivers and ORMs ask a new connection (its
// version, its time zone, its settings, whether it is alive). Which request opens a connection depends on timing, so
// these are answered without being an effect: from any recording in the slice, else from the built-in answers below.

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	setupSettings = `names|character set|charset|client_encoding|time zone|timezone|time_zone|datestyle|intervalstyle|client_min_messages` +
		`|standard_conforming_strings|extra_float_digits|application_name|bytea_output|autocommit|sql_mode|sql_auto_is_null` +
		`|collation_connection|character_set_[a-z]+`
	setupPragmas = `foreign_keys|journal_mode|busy_timeout|synchronous|cache_size|temp_store|mmap_size|encoding|read_uncommitted|locking_mode` +
		`|recursive_triggers|case_sensitive_like|legacy_alter_table|wal_autocheckpoint|trusted_schema|query_only|secure_delete`
	// What a SELECT may ask, each with an optional alias: a statement is setup only when it asks nothing else. A
	// recording has "?" where a literal was.
	setupAsk = `(?:pg_catalog\.)?(?:version|current_schema|current_database|database)\(\)|@@[a-z_.]+|1|sqlite_version\(\)` +
		`|sqlite_compileoption_used\((?:'[a-z0-9_]+'|\?)\)|convert_tz\((?:'[^']*', ?'[^']*', ?'[^']*'|\?)\) is not null`
	setupItem = `(?:` + setupAsk + `)(?: as ["` + "`" + `]?[a-z_]+["` + "`" + `]?)?`
)

var (
	setupStatement = regexp.MustCompile(`(?s)^(?:` + strings.Join([]string{
		`set (?:session |@@session\.|@@)?(?:` + setupSettings + `)\b.*`,
		`set session (?:characteristics as )?transaction .*`,
		`select (?:pg_catalog\.)?set_config\('timezone',.*`,
		`select ` + setupItem + `(?:, ?` + setupItem + `)*`,
		`select \* from (?:pg_catalog\.)?(?:version|current_schema)\(\)`,
		`show (?:server_version|server_version_num|standard_conforming_strings|transaction isolation level|client_encoding|timezone|max_identifier_length)`,
		`show (?:session |global )?variables like (?:'[a-z_%]+'|\?)`,
		`(?:with ranges as \(.*\) ?)?select .* from (?:pg_catalog\.)?pg_type\b.*`,
		`pragma (?:` + setupPragmas + `)\b.*`,
	}, "|") + `)$`)
	setupAsked = regexp.MustCompile(`(` + setupAsk + `)(?: as ["` + "`" + `]?([a-z_]+)["` + "`" + `]?)?`)

	// A current server of each kind, where the recording does not say which one the app has. New enough for every
	// framework release: Django refuses a server older than it supports.
	serverVersions = map[string]string{"postgres": "16.0", "mysql": "8.4.0"}
	serverVersion  = regexp.MustCompile(`^(5\.5\.5-)?([0-9][0-9A-Za-z.+~_-]{0,63})`)
	versionDigits  = regexp.MustCompile(`[0-9]+`)

	postgresSettings = map[string]string{
		"standard_conforming_strings": "on",
		"transaction isolation level": "read committed", "client_encoding": "UTF8", "timezone": "UTC", "max_identifier_length": "63",
	}
	mysqlVariables = map[string]string{
		"transaction_isolation": "REPEATABLE-READ", "tx_isolation": "REPEATABLE-READ", "sql_mode": "",
		"default_storage_engine": "InnoDB", "character_set_client": "utf8mb4", "collation_connection": "utf8mb4_general_ci",
	}
)

// setupKey is the SQL in its compared form when it is connection setup. Statements sent together are setup when each
// one is.
func setupKey(sql string) (string, bool) {
	if len(sql) > 4096 {
		return "", false
	}
	if strings.Contains(strings.ReplaceAll(sql, "@@", ""), "@") {
		return "", false // a user variable (@tenant) is the app's own state
	}
	statements := setupStatements(sql)
	for i, one := range statements {
		statements[i] = asciiLower(one)
		if !setupStatement.MatchString(statements[i]) {
			return "", false
		}
	}
	return strings.Join(statements, "; "), len(statements) > 0
}

// setupStatements are the statements of a text, each with its whitespace collapsed.
func setupStatements(sql string) []string {
	statements := strings.Split(trimWS(wsRun.ReplaceAllString(sql, " ")), ";")
	for i := range statements {
		statements[i] = trimWS(statements[i])
	}
	if last := len(statements) - 1; statements[last] == "" {
		statements = statements[:last]
	}
	return statements
}

// setupColumn is what the server calls a column: at is the item and its alias in body, and spelled is body as the app
// wrote it. Postgres reads a name without quotes in lower case, and calls one with no alias by its function's name; the
// others keep the spelling, and use the expression.
func setupColumn(dialect, body, spelled string, at []int) string {
	if at[4] >= 0 {
		if quoted := strings.HasSuffix(body[at[0]:at[1]], `"`) || strings.HasSuffix(body[at[0]:at[1]], "`"); !quoted && dialect == "postgres" {
			return body[at[4]:at[5]]
		}
		return spelled[at[4]:at[5]]
	}
	if dialect != "postgres" {
		return spelled[at[2]:at[3]]
	}
	item := body[at[2]:at[3]]
	if item == "1" {
		return "?column?"
	}
	return strings.Replace(strings.Replace(item, "pg_catalog.", "", 1), "()", "", 1)
}

// cleanVersion is a server's version without the packager's note ("16.4 (Debian 16.4-1)") or the prefix that old
// MariaDB servers greet with ("5.5.5-10.11.6-MariaDB"). Empty when it is none.
func cleanVersion(said string) string {
	if m := serverVersion.FindStringSubmatch(said); m != nil {
		return m[2]
	}
	return ""
}

// versionNumber is Postgres's server_version_num: 16.4 is 160004, 9.6.24 is 90624.
func versionNumber(version string) int {
	var n [3]int
	for i, d := range versionDigits.FindAllString(version, 3) {
		n[i], _ = strconv.Atoi(d)
	}
	if n[0] >= 10 {
		return n[0]*10000 + n[1]
	}
	return n[0]*10000 + n[1]*100 + n[2]
}

func setupValue(dialect, item, version string) any {
	item = strings.Replace(item, "pg_catalog.", "", 1)
	switch {
	case item == "version()" && dialect == "mysql":
		return version
	case item == "version()":
		return "PostgreSQL " + version + " on x86_64-pc-linux-gnu, compiled by gcc, 64-bit"
	case item == "sqlite_version()":
		return "3.45.0"
	case item == "current_schema()":
		return "public"
	case item == "database()", item == "current_database()":
		return "app"
	case strings.HasPrefix(item, "@@"):
		name := strings.Replace(strings.Replace(item[2:], "session.", "", 1), "global.", "", 1)
		if name == "version" {
			return version
		}
		if v, ok := mysqlVariables[name]; ok {
			return v
		}
		return 0
	case item == "1", strings.HasPrefix(item, "convert_tz"):
		return 1
	}
	return 0
}

type setupAnswer struct {
	Columns  []map[string]string `json:"columns"`
	Rows     [][]any             `json:"rows"`
	RowCount int                 `json:"row_count"`
	Command  string              `json:"command"`
}

// builtInAnswer is the answer when no recording has one: a server of this version with default settings.
func builtInAnswer(dialect, sql, version string) setupAnswer {
	if dialect == "" {
		dialect = "postgres" // pgx
	}
	if version == "" {
		version = serverVersions[dialect]
	}
	var spelled string
	if statements := setupStatements(sql); len(statements) > 0 {
		spelled = statements[len(statements)-1] // of several, the last one's answer, as drivers give
	}
	key := asciiLower(spelled)
	one := func(columns []string, row []any) setupAnswer {
		a := setupAnswer{Rows: [][]any{row}, RowCount: 1, Command: "SELECT"}
		for _, c := range columns {
			a.Columns = append(a.Columns, map[string]string{"name": c})
		}
		return a
	}
	word, rest, _ := strings.Cut(key, " ")
	switch {
	case word == "select" && !strings.Contains(key, "pg_type") && !strings.Contains(key, "set_config("):
		var columns []string
		var row []any
		body := strings.TrimPrefix(rest, "* from ")
		spelled = spelled[len(spelled)-len(body):]
		for _, at := range setupAsked.FindAllStringSubmatchIndex(body, -1) {
			columns = append(columns, setupColumn(dialect, body, spelled, at))
			row = append(row, setupValue(dialect, body[at[2]:at[3]], version))
		}
		return one(columns, row)
	case key == "show server_version":
		return one([]string{rest}, []any{version})
	case key == "show server_version_num":
		return one([]string{rest}, []any{strconv.Itoa(versionNumber(version))})
	case word == "show":
		if v, ok := postgresSettings[rest]; ok {
			return one([]string{strings.ReplaceAll(rest, "transaction isolation level", "transaction_isolation")}, []any{v})
		}
	case word == "pragma" && !strings.ContainsAny(rest, "=("):
		if rest == "encoding" {
			return one([]string{rest}, []any{"UTF-8"})
		}
		return one([]string{rest}, []any{0})
	}
	return setupAnswer{Columns: []map[string]string{}, Rows: [][]any{}, Command: strings.ToUpper(word)}
}

// recordedVersions are the version of each server the slice's calls were made to. It decides what an ORM sends: MariaDB
// returns the ids of new rows from the INSERT, MySQL does not.
func (s *sdkState) recordedVersions(replay map[string]*recordedExchange) {
	for _, ex := range inOrder(replay) {
		for _, e := range ex.Effects {
			var r struct {
				Version string `json:"server_version"`
			}
			if e.Kind == "sql" && len(e.Response) > 0 && e.Response[0] == '{' && json.Unmarshal(e.Response, &r) == nil && s.serverVersion(e.Target) == "" {
				s.noteServerVersion(e.Target, r.Version)
			}
		}
	}
}

// noteServerVersion keeps what a database server said it is: it goes with the calls made to it (algorithms.md 2.6).
func (s *sdkState) noteServerVersion(target, said string) {
	if v := cleanVersion(said); v != "" {
		s.versions.Store(target, v)
	}
}

func (s *sdkState) serverVersion(target string) string {
	v, _ := s.versions.Load(target)
	version, _ := v.(string)
	return version
}

// asksByLiteral reports whether the statement asks about something its text names in a literal, which a recording does
// not keep.
func asksByLiteral(setup string) bool {
	return (strings.Contains(setup, "'") || strings.Contains(setup, "pg_type")) && SQLKey(setup) != setup
}

// answerKey: a setup statement's answer is of the same target, compared form and parameters (as recorded).
func answerKey(target, setup string, request any) string {
	if asksByLiteral(setup) {
		setup = SQLKey(setup)
	}
	params, _ := objGet(request, "params").([]any)
	if len(params) == 0 {
		return target + "|" + setup + "|"
	}
	return target + "|" + setup + "|" + jsonString(params)
}

// said is an answer to compare. The server's version is with the first call of a request, whichever that is.
func said(response json.RawMessage) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(response, &fields) != nil {
		return string(response)
	}
	delete(fields, "server_version")
	b, _ := json.Marshal(fields)
	return string(b)
}

// recordedAnswers are the oldest recorded answer of each setup statement in the slice, by answerKey. Of statements that
// differ in a literal the recording does not have, none is the answer unless they all got the same one: nil.
func recordedAnswers(replay map[string]*recordedExchange) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, ex := range inOrder(replay) {
		for _, e := range ex.Effects {
			if e.Kind != "sql" || e.Error != "" || len(e.Response) == 0 || e.Response[0] != '{' {
				continue
			}
			request, err := parseJSON(e.Request)
			if err != nil {
				continue
			}
			if setup, ok := setupKey(objStr(request, "sql")); ok {
				key := answerKey(e.Target, setup, request)
				if first, had := out[key]; !had {
					out[key] = e.Response
				} else if strings.Contains(setup, "?") && strings.HasSuffix(key, "|") && said(first) != said(e.Response) {
					out[key] = nil
				}
			}
		}
	}
	return out
}

// replayRequest is what a recording holds as the request of this query: how its parameters are compared with a recorded
// one's.
func (s *sdkState) replayRequest(x *exchange, q SQLRequest) (out any) {
	if len(q.Params) == 0 {
		return nil
	}
	defer func() { _ = recover() }() // parameters that cannot be redacted match nothing
	r := s.red()
	if x != nil {
		r = x.replayRedactor(r)
	}
	return sqlCodec{}.redactRequest(r, q)
}

// inOrder is the slice's exchanges, oldest first.
func inOrder(replay map[string]*recordedExchange) []*recordedExchange {
	ids := make([]string, 0, len(replay))
	for id := range replay {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := replay[ids[i]], replay[ids[j]]
		return a.StartedAt < b.StartedAt || a.StartedAt == b.StartedAt && ids[i] < ids[j]
	})
	out := make([]*recordedExchange, len(ids))
	for i, id := range ids {
		out[i] = replay[id]
	}
	return out
}

// ownAnswer is what the replayed request's own recording answered. Only the request's calls, in their order, tell setup
// statements apart that differ in a literal; the others are answered alike everywhere.
func (s *sdkState) ownAnswer(x *exchange, kind, setup string, request any) json.RawMessage {
	if x == nil || x.replay == nil || x.replay.exchangeID == "" || !asksByLiteral(setup) {
		return nil
	}
	key := replayKey(x.replayRedactor(s.red()), kind, request, "", false)
	x.mu.Lock()
	rec := x.replay.take(kind, key)
	x.mu.Unlock()
	if rec == nil || rec.Error != "" || len(rec.Response) == 0 || rec.Response[0] != '{' {
		return nil
	}
	return rec.Response
}

// aside answers a statement or a command that no recording has to answer: connection setup wherever it is made, and
// whatever the app asks outside a replayed request (as it starts, in a background job, in a health check), which gets
// an empty answer. There need not be a database or a cache. Other kinds of call are made as usual: nil.
func (s *sdkState) aside(x *exchange, kind, target string, request any) *call {
	if kind != "sql" && kind != "cache" {
		return nil
	}
	if q, ok := request.(SQLRequest); ok {
		if key, ok := setupKey(q.SQL); ok {
			answer := s.ownAnswer(x, kind, key, request)
			if answer == nil {
				answer = s.setupAnswers[answerKey(target, key, s.replayRequest(x, q))]
			}
			if answer == nil {
				answer, _ = json.Marshal(builtInAnswer(q.dialect, q.SQL, s.serverVersion(target)))
			}
			return &call{s: s, replay: true, outside: true, rec: &recordedEffect{Response: answer}}
		}
	}
	if x != nil && x.replay != nil && x.replay.exchangeID != "" {
		return nil
	}
	answer := json.RawMessage("null")
	if kind == "sql" {
		answer = json.RawMessage(`{"columns":[],"rows":[],"row_count":0,"last_insert_id":0}`)
	}
	return &call{s: s, replay: true, outside: true, rec: &recordedEffect{Response: answer}}
}
