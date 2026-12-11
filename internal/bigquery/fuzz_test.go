package bigquery

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// FuzzDecodeRows feeds arbitrary row bytes to the decoder against fixed
// schemas. It must never panic, and a decoded row has every schema field.
func FuzzDecodeRows(f *testing.F) {
	f.Add([]byte(`{"f":[{"v":"dev@example.com"},{"v":"o/r"},{"v":"abc"},{"v":"1"},{"v":"true"},{"v":"1.5"},{"v":"1756684800000000"},{"v":[{"v":{"f":[{"v":"a"},{"v":"2025-01-01"}]}}]},{"v":{"f":[{"v":"2"},{"v":[{"v":"t"}]}]}}]}`))
	f.Add([]byte(`{"f":[{"v":null},{"v":null},{"v":null},{"v":null},{"v":null},{"v":null},{"v":"1.7E9"},{"v":null},{"v":null}]}`))
	f.Add([]byte(`{"f":[]}`))
	f.Add([]byte(`null`))
	sc := mustSchema(f, pushSchema)
	f.Fuzz(func(t *testing.T, row []byte) {
		rows, err := DecodeRows(sc, []json.RawMessage{row})
		if err != nil {
			return
		}
		if len(rows) != 1 || len(rows[0]) != len(sc.Fields) {
			t.Fatalf("decoded %v", rows)
		}
	})
}

// FuzzDecodeSchemaRow fuzzes the schema too, as the server supplies both.
func FuzzDecodeSchemaRow(f *testing.F) {
	f.Add([]byte(pushSchema), []byte(`{"f":[{"v":"a"}]}`))
	f.Add([]byte(`{"fields":[{"name":"x","type":"RECORD","mode":"REPEATED","fields":[{"name":"y","type":"TIMESTAMP"}]}]}`), []byte(`{"f":[{"v":[{"v":{"f":[{"v":"1e3"}]}}]}]}`))
	f.Fuzz(func(t *testing.T, schema, row []byte) {
		var sc Schema
		if json.Unmarshal(schema, &sc) != nil {
			return
		}
		_, _ = DecodeRows(sc, []json.RawMessage{row})
	})
}

// FuzzParseError: any error body maps to an APIError with a sentinel.
func FuzzParseError(f *testing.F) {
	f.Add(401, []byte(`{"error":{"code":401,"message":"Login Required","errors":[{"reason":"required"}],"status":"UNAUTHENTICATED"}}`))
	f.Add(400, []byte(`{"error":{"errors":[{"reason":"bytesBilledLimitExceeded"}]}}`))
	f.Add(502, []byte(`<html>`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		e := parseError(status, body)
		if e == nil || e.kind == nil || errors.Unwrap(e) == nil {
			t.Fatalf("no sentinel for %d %q", status, body)
		}
		_ = e.Error()
	})
}

// FuzzToPage covers the whole response decoder on a completed page.
func FuzzToPage(f *testing.F) {
	f.Add([]byte(page1))
	f.Add([]byte(incompleteJ1))
	f.Add([]byte(`{"jobComplete":true,"errors":[{"reason":"invalidQuery"}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var resp queryResponse
		if json.Unmarshal(body, &resp) != nil {
			return
		}
		_, _ = toPage(&resp, nil)
	})
}

// FuzzParseServiceAccount: a key file never panics the parser, and no error
// repeats the private_key value.
func FuzzParseServiceAccount(f *testing.F) {
	f.Add("-----BEGIN PRIVATE KEY-----\nMIIsynthetic\n-----END PRIVATE KEY-----\n", "https://oauth2.googleapis.com/token")
	f.Add("MIIsyntheticsynthetic", "https://evil.example/token")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, key, tokenURI string) {
		kf, err := json.Marshal(map[string]string{
			"type": "service_account", "client_email": "svc@example.com",
			"private_key": key, "token_uri": tokenURI,
		})
		if err != nil {
			return
		}
		_, err = parseServiceAccount(kf)
		if err != nil && len(key) >= 12 && !strings.Contains(tokenURI, key) && strings.Contains(err.Error(), key) {
			t.Fatalf("error repeats the key: %v", err)
		}
	})
}
