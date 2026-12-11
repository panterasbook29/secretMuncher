package bigquery

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Field is one column of a result schema (TableFieldSchema).
type Field struct {
	Name   string  `json:"name"`
	Type   string  `json:"type"`
	Mode   string  `json:"mode,omitempty"`
	Fields []Field `json:"fields,omitempty"`
}

// Schema is a result schema.
type Schema struct {
	Fields []Field `json:"fields"`
}

// Row is one decoded result row, keyed by column name. Values are nil (NULL),
// string, int64, float64, bool, time.Time (TIMESTAMP and DATE, in UTC), []any
// (REPEATED) or Row (RECORD / STRUCT).
type Row map[string]any

// maxDepth bounds recursion on a server-supplied schema. BigQuery allows 15
// levels of nesting.
const maxDepth = 32

type cell struct {
	V json.RawMessage `json:"v"`
}

type tableRow struct {
	F []cell `json:"f"`
}

// DecodeRows decodes raw rows ({"f":[{"v":...}]}) against a schema.
func DecodeRows(s Schema, raw []json.RawMessage) ([]Row, error) {
	if err := checkSchema(s.Fields, 0); err != nil {
		return nil, err
	}
	out := make([]Row, 0, len(raw))
	for i, r := range raw {
		row, err := decodeRecord(s.Fields, r, 0)
		if err != nil {
			return nil, fmt.Errorf("bigquery: row %d: %w", i, err)
		}
		out = append(out, row)
	}
	return out, nil
}

// checkSchema rejects schemas the decoder cannot represent before any row is
// read, so a bad schema fails the same way with or without rows.
func checkSchema(fs []Field, depth int) error {
	if depth > maxDepth {
		return errors.New("bigquery: schema nested too deep")
	}
	seen := make(map[string]bool, len(fs))
	for _, f := range fs {
		if f.Name == "" || seen[f.Name] {
			return fmt.Errorf("bigquery: schema has an empty or duplicate field name %q", truncate(f.Name, 40))
		}
		seen[f.Name] = true
		switch strings.ToUpper(f.Mode) {
		case "", "NULLABLE", "REQUIRED", "REPEATED":
		default:
			return fmt.Errorf("bigquery: field %s has unknown mode %q", truncate(f.Name, 40), truncate(f.Mode, 20))
		}
		if isRecord(f.Type) {
			if len(f.Fields) == 0 {
				return fmt.Errorf("bigquery: record field %s has no fields", truncate(f.Name, 40))
			}
			if err := checkSchema(f.Fields, depth+1); err != nil {
				return err
			}
			continue
		}
		if _, ok := scalarKinds[strings.ToUpper(f.Type)]; !ok {
			return fmt.Errorf("bigquery: field %s has unsupported type %q", truncate(f.Name, 40), truncate(f.Type, 20))
		}
	}
	return nil
}

func isRecord(t string) bool {
	t = strings.ToUpper(t)
	return t == "RECORD" || t == "STRUCT"
}

type scalarKind int

const (
	kString scalarKind = iota
	kInt
	kFloat
	kBool
	kTimestamp
	kDate
)

// scalarKinds lists the types the decoder accepts. Types with no natural Go
// value here (NUMERIC, BYTES as base64, JSON, ...) stay strings.
var scalarKinds = map[string]scalarKind{
	"STRING": kString, "BYTES": kString, "NUMERIC": kString, "BIGNUMERIC": kString,
	"JSON": kString, "GEOGRAPHY": kString, "TIME": kString, "DATETIME": kString, "INTERVAL": kString,
	"INTEGER": kInt, "INT64": kInt,
	"FLOAT": kFloat, "FLOAT64": kFloat,
	"BOOLEAN": kBool, "BOOL": kBool,
	"TIMESTAMP": kTimestamp,
	"DATE":      kDate,
}

func decodeRecord(fs []Field, raw json.RawMessage, depth int) (Row, error) {
	if depth > maxDepth {
		return nil, errors.New("nested too deep")
	}
	var tr tableRow
	if err := json.Unmarshal(raw, &tr); err != nil {
		return nil, errors.New("record is not {\"f\":[...]}")
	}
	if len(tr.F) != len(fs) {
		return nil, fmt.Errorf("record has %d cells, schema has %d fields", len(tr.F), len(fs))
	}
	row := make(Row, len(fs))
	for i, f := range fs {
		v, err := decodeField(f, tr.F[i].V, depth)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		row[f.Name] = v
	}
	return row, nil
}

func isNull(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null"
}

func decodeField(f Field, raw json.RawMessage, depth int) (any, error) {
	if strings.EqualFold(f.Mode, "REPEATED") {
		if isNull(raw) {
			return []any{}, nil
		}
		var cells []cell
		if err := json.Unmarshal(raw, &cells); err != nil {
			return nil, errors.New("repeated value is not [{\"v\":...}]")
		}
		out := make([]any, 0, len(cells))
		for _, c := range cells {
			v, err := decodeOne(f, c.V, depth)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return decodeOne(f, raw, depth)
}

func decodeOne(f Field, raw json.RawMessage, depth int) (any, error) {
	if isNull(raw) {
		return nil, nil
	}
	if isRecord(f.Type) {
		return decodeRecord(f.Fields, raw, depth+1)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, errors.New("scalar is not a JSON string")
	}
	return decodeScalar(strings.ToUpper(f.Type), s)
}

func decodeScalar(typ, s string) (any, error) {
	switch scalarKinds[typ] {
	case kInt:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad INTEGER %q", truncate(s, 30))
		}
		return n, nil
	case kFloat:
		x, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("bad FLOAT %q", truncate(s, 30))
		}
		return x, nil
	case kBool:
		switch s {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, fmt.Errorf("bad BOOLEAN %q", truncate(s, 30))
	case kTimestamp:
		return parseTimestamp(s)
	case kDate:
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return nil, fmt.Errorf("bad DATE %q", truncate(s, 30))
		}
		return t, nil
	}
	return s, nil
}

// parseTimestamp reads both encodings. With useInt64Timestamp (what this
// client asks for) a TIMESTAMP is integer microseconds. Without it, BigQuery
// sends float seconds such as "1.7253312E9".
func parseTimestamp(s string) (time.Time, error) {
	if !strings.ContainsAny(s, ".eE") {
		us, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("bad TIMESTAMP %q", truncate(s, 30))
		}
		return time.UnixMicro(us).UTC(), nil
	}
	sec, err := strconv.ParseFloat(s, 64)
	// BigQuery's range ends in year 9999 (about 2.5e11 s). The bound keeps the
	// int64 conversion below well defined.
	if err != nil || math.IsNaN(sec) || math.IsInf(sec, 0) || math.Abs(sec) > 1e12 {
		return time.Time{}, fmt.Errorf("bad TIMESTAMP %q", truncate(s, 30))
	}
	whole, frac := math.Modf(sec)
	return time.Unix(int64(whole), int64(math.Round(frac*1e6))*1000).UTC(), nil
}
