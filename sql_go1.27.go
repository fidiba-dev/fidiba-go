//go:build go1.27

package fidiba

// As of Go 1.27 a driver can scan a column into the app's own variable (driver.RowsColumnScanner), and database/sql then
// never calls Next. pgx's stdlib does so from 5.11, and it is how an app reads an array into a slice.

import (
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// scanning is the rows for database/sql: they scan as the driver's do.
func (r *wRows) scanning() driver.Rows {
	if sc, ok := r.Rows.(driver.RowsColumnScanner); ok {
		return &scanRows{wRows: r, sc: sc}
	}
	return r
}

type scanRows struct {
	*wRows
	sc driver.RowsColumnScanner
}

func (r *scanRows) NextRow() error {
	if err := r.sc.NextRow(); err != nil {
		return r.ended(err)
	}
	if !r.wantsRow() {
		return nil
	}
	row := make([]driver.Value, len(r.Columns()))
	for i := range row {
		var v any
		if err := r.sc.ScanColumn(driver.ScanContext{}, i, &v); err != nil {
			r.lost() // the app may still read it into a variable of its own type
			return nil
		}
		row[i] = v
	}
	r.keep(row)
	return nil
}

func (r *scanRows) ScanColumn(ctx driver.ScanContext, i int, dest any) error {
	return r.sc.ScanColumn(ctx, i, dest)
}

func (r *replayedRows) scanning() driver.Rows { return &replayedScan{replayedRows: r} }

// replayedScan also reads what only a driver that scans can give: arrays into slices, JSON into structs and maps.
type replayedScan struct {
	*replayedRows
	row []driver.Value
}

func (r *replayedScan) NextRow() error {
	if r.i >= len(r.rows) {
		return r.err
	}
	r.row = r.rows[r.i]
	r.i++
	return nil
}

func (r *replayedScan) ScanColumn(ctx driver.ScanContext, i int, dest any) error {
	if i >= len(r.row) {
		return errors.New("fidiba replay: the recorded row has no such column")
	}
	if v := reflect.ValueOf(dest); v.Kind() == reflect.Pointer && !v.IsNil() && isNative(v.Type()) {
		return scanNative(v.Elem(), r.row[i])
	}
	return sql.ConvertAssign(ctx, dest, r.row[i])
}

var (
	scannerType = reflect.TypeFor[sql.Scanner]()
	timeType    = reflect.TypeFor[time.Time]()
)

// isNative reports whether database/sql has no conversion to what t points to.
func isNative(t reflect.Type) bool {
	for range 8 { // a defined pointer type can point to itself
		if t.Implements(scannerType) {
			return false
		}
		if t.Kind() != reflect.Pointer {
			break
		}
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Slice:
		return t.Elem().Kind() != reflect.Uint8
	case reflect.Struct:
		return !t.ConvertibleTo(timeType)
	case reflect.Map, reflect.Array:
		return true
	}
	return false
}

// scanNative reads the recorded text of an array or a JSON value.
func scanNative(dest reflect.Value, v driver.Value) error {
	var text string
	switch x := v.(type) {
	case nil:
		dest.SetZero()
		return nil
	case string:
		text = x
	case []byte:
		text = string(x)
	default:
		return fmt.Errorf("fidiba replay: cannot scan %T into %s", v, dest.Type())
	}
	for dest.Kind() == reflect.Pointer {
		p := reflect.New(dest.Type().Elem())
		dest.Set(p)
		dest = p.Elem()
	}
	if dest.Kind() == reflect.Slice && strings.HasPrefix(text, "{") {
		rest, err := scanArray(dest, text)
		if err == nil && rest != "" {
			err = errArray
		}
		return err
	}
	return json.Unmarshal([]byte(text), dest.Addr().Interface())
}

// scanArray reads a Postgres array ({a,"b c",NULL,{...}}) into a slice, and returns what follows it.
func scanArray(dest reflect.Value, s string) (string, error) {
	out := reflect.MakeSlice(dest.Type(), 0, 4)
	s = s[1:]
	for first := true; ; first = false {
		if s == "" {
			return "", errArray
		}
		if s[0] == '}' && first {
			dest.Set(out)
			return s[1:], nil
		}
		item := reflect.New(dest.Type().Elem()).Elem()
		var err error
		if s[0] == '{' && item.Kind() == reflect.Slice {
			s, err = scanArray(item, s)
		} else {
			var text string
			var quoted bool
			if text, quoted, s, err = arrayItem(s); err == nil {
				err = scanItem(item, text, !quoted && strings.EqualFold(text, "null"))
			}
		}
		if err != nil {
			return "", err
		}
		out = reflect.Append(out, item)
		if s == "" || s[0] != ',' && s[0] != '}' {
			return "", errArray
		}
		end := s[0] == '}'
		s = s[1:]
		if end {
			dest.Set(out)
			return s, nil
		}
	}
}

func scanItem(item reflect.Value, text string, null bool) error {
	dest := item.Addr().Interface()
	if null {
		return sql.ConvertAssign(driver.ScanContext{}, dest, nil)
	}
	if b, ok := dest.(*[]byte); ok && strings.HasPrefix(text, `\x`) {
		var err error
		*b, err = hex.DecodeString(text[2:])
		return err
	}
	if isNative(reflect.TypeOf(dest)) {
		return scanNative(item, text)
	}
	switch item.Interface().(type) {
	case bool, *bool:
		return sql.ConvertAssign(driver.ScanContext{}, dest, text == "t" || text == "true")
	case time.Time, *time.Time:
		for _, layout := range []string{"2006-01-02 15:04:05.999999999Z07", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05.999999999", time.DateOnly, time.RFC3339Nano} {
			if t, err := time.Parse(layout, text); err == nil {
				return sql.ConvertAssign(driver.ScanContext{}, dest, t)
			}
		}
	}
	return sql.ConvertAssign(driver.ScanContext{}, dest, text)
}
