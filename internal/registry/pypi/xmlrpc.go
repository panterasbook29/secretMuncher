package pypi

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/panterasbook29/secretMuncher/internal/registry"
)

// XML-RPC limits. Real answers are flat lists of pairs.
const (
	maxXMLDepth  = 32
	maxXMLValues = 200000
)

// ErrNoXMLRPC means the client has no Poster, so XML-RPC is off.
var ErrNoXMLRPC = errors.New("pypi: XML-RPC is not configured")

// Kind is the type of an XML-RPC value.
type Kind int

// Value kinds.
const (
	KString Kind = iota
	KInt
	KBool
	KDouble
	KBase64
	KDateTime
	KNil
	KArray
	KStruct
)

// Value is one decoded XML-RPC value. Str holds the text of string, double,
// base64 and dateTime values.
type Value struct {
	Kind   Kind
	Str    string
	Int    int64
	Bool   bool
	Array  []Value
	Struct map[string]Value
}

// Fault is an XML-RPC fault answer.
type Fault struct {
	Code   int64
	String string
}

func (f *Fault) Error() string {
	return fmt.Sprintf("XML-RPC fault %d: %s", f.Code, f.String)
}

// DecodeResponse decodes a methodResponse. A fault comes back as *Fault. Any
// DTD is refused, so no entity is ever defined or expanded, and nesting and
// value counts are capped.
func DecodeResponse(body []byte) (Value, error) {
	x := &xr{d: xml.NewDecoder(bytes.NewReader(body))}
	x.d.Strict = true
	v, err := x.response()
	if err != nil {
		var f *Fault
		if errors.As(err, &f) {
			return Value{}, err
		}
		return Value{}, fmt.Errorf("%w: XML-RPC: %v", registry.ErrMalformed, err)
	}
	return v, nil
}

type xr struct {
	d      *xml.Decoder
	values int
}

// next returns the next start or end element, skipping the XML declaration,
// comments and whitespace. Text between elements is an error.
func (x *xr) next() (xml.Token, error) {
	for {
		t, err := x.d.Token()
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement, xml.EndElement:
			return t, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errors.New("unexpected text")
			}
		case xml.Directive:
			return nil, errors.New("DTD or directive refused")
		}
	}
}

func (x *xr) expectStart(name string) error {
	t, err := x.next()
	if err != nil {
		return err
	}
	if s, ok := t.(xml.StartElement); !ok || s.Name.Local != name {
		return fmt.Errorf("want <%s>", name)
	}
	return nil
}

func (x *xr) expectEnd(name string) error {
	t, err := x.next()
	if err != nil {
		return err
	}
	if e, ok := t.(xml.EndElement); !ok || e.Name.Local != name {
		return fmt.Errorf("want </%s>", name)
	}
	return nil
}

func (x *xr) response() (Value, error) {
	if err := x.expectStart("methodResponse"); err != nil {
		return Value{}, err
	}
	t, err := x.next()
	if err != nil {
		return Value{}, err
	}
	s, ok := t.(xml.StartElement)
	if !ok {
		return Value{}, errors.New("empty methodResponse")
	}
	var v Value
	switch s.Name.Local {
	case "params":
		v, err = x.params()
	case "fault":
		v, err = x.wrapped("fault")
		if err == nil {
			err = faultOf(v)
		}
	default:
		err = fmt.Errorf("unexpected <%s>", clipName(s.Name.Local))
	}
	if err != nil {
		return Value{}, err
	}
	if err := x.expectEnd("methodResponse"); err != nil {
		return Value{}, err
	}
	if _, err := x.next(); err != io.EOF {
		return Value{}, errors.New("content after methodResponse")
	}
	return v, nil
}

func (x *xr) params() (Value, error) {
	if err := x.expectStart("param"); err != nil {
		return Value{}, err
	}
	v, err := x.wrapped("param")
	if err != nil {
		return Value{}, err
	}
	return v, x.expectEnd("params")
}

// wrapped reads <value>...</value></outer>.
func (x *xr) wrapped(outer string) (Value, error) {
	if err := x.expectStart("value"); err != nil {
		return Value{}, err
	}
	v, err := x.value(0)
	if err != nil {
		return Value{}, err
	}
	return v, x.expectEnd(outer)
}

func faultOf(v Value) error {
	if v.Kind != KStruct {
		return errors.New("fault is not a struct")
	}
	return &Fault{Code: v.Struct["faultCode"].Int, String: clipText(v.Struct["faultString"].Str)}
}

// value reads after <value> up to and including </value>. Bare text is a
// string, per the XML-RPC spec.
func (x *xr) value(depth int) (Value, error) {
	if depth > maxXMLDepth {
		return Value{}, errors.New("nesting too deep")
	}
	if x.values++; x.values > maxXMLValues {
		return Value{}, errors.New("too many values")
	}
	var text strings.Builder
	var v Value
	typed := false
	for {
		t, err := x.d.Token()
		if err != nil {
			return Value{}, err
		}
		switch t := t.(type) {
		case xml.CharData:
			text.Write(t)
		case xml.Directive:
			return Value{}, errors.New("DTD or directive refused")
		case xml.StartElement:
			if typed {
				return Value{}, errors.New("two types in one value")
			}
			typed = true
			if v, err = x.typed(t.Name.Local, depth); err != nil {
				return Value{}, err
			}
		case xml.EndElement:
			if t.Name.Local != "value" {
				return Value{}, errors.New("want </value>")
			}
			if !typed {
				return Value{Kind: KString, Str: text.String()}, nil
			}
			if len(bytes.TrimSpace([]byte(text.String()))) > 0 {
				return Value{}, errors.New("text beside a typed value")
			}
			return v, nil
		}
	}
}

func (x *xr) typed(name string, depth int) (Value, error) {
	switch name {
	case "array":
		return x.array(depth)
	case "struct":
		return x.structure(depth)
	case "nil":
		return Value{Kind: KNil}, x.expectEnd("nil")
	}
	s, err := x.text(name)
	if err != nil {
		return Value{}, err
	}
	switch name {
	case "string":
		return Value{Kind: KString, Str: s}, nil
	case "int", "i4", "i8":
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return Value{Kind: KInt, Int: n}, err
	case "boolean":
		switch strings.TrimSpace(s) {
		case "0":
			return Value{Kind: KBool}, nil
		case "1":
			return Value{Kind: KBool, Bool: true}, nil
		}
		return Value{}, errors.New("bad boolean")
	case "double":
		if _, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err != nil {
			return Value{}, err
		}
		return Value{Kind: KDouble, Str: strings.TrimSpace(s)}, nil
	case "base64":
		return Value{Kind: KBase64, Str: strings.TrimSpace(s)}, nil
	case "dateTime.iso8601":
		return Value{Kind: KDateTime, Str: strings.TrimSpace(s)}, nil
	}
	return Value{}, fmt.Errorf("unknown type <%s>", clipName(name))
}

// text reads character data up to </name>. A child element is an error.
func (x *xr) text(name string) (string, error) {
	var b strings.Builder
	for {
		t, err := x.d.Token()
		if err != nil {
			return "", err
		}
		switch t := t.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.StartElement, xml.Directive:
			return "", fmt.Errorf("markup inside <%s>", name)
		case xml.EndElement:
			if t.Name.Local != name {
				return "", fmt.Errorf("want </%s>", name)
			}
			return b.String(), nil
		}
	}
}

func (x *xr) array(depth int) (Value, error) {
	if err := x.expectStart("data"); err != nil {
		return Value{}, err
	}
	v := Value{Kind: KArray}
	for {
		t, err := x.next()
		if err != nil {
			return Value{}, err
		}
		if e, ok := t.(xml.EndElement); ok && e.Name.Local == "data" {
			return v, x.expectEnd("array")
		}
		if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "value" {
			return Value{}, errors.New("want <value> in <data>")
		}
		item, err := x.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		v.Array = append(v.Array, item)
	}
}

func (x *xr) structure(depth int) (Value, error) {
	v := Value{Kind: KStruct, Struct: map[string]Value{}}
	for {
		t, err := x.next()
		if err != nil {
			return Value{}, err
		}
		if e, ok := t.(xml.EndElement); ok && e.Name.Local == "struct" {
			return v, nil
		}
		if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "member" {
			return Value{}, errors.New("want <member> in <struct>")
		}
		if err := x.expectStart("name"); err != nil {
			return Value{}, err
		}
		name, err := x.text("name")
		if err != nil {
			return Value{}, err
		}
		if err := x.expectStart("value"); err != nil {
			return Value{}, err
		}
		item, err := x.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		v.Struct[strings.TrimSpace(name)] = item
		if err := x.expectEnd("member"); err != nil {
			return Value{}, err
		}
	}
}

func clipText(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// UserPackages calls user_packages(user): the projects a PyPI user holds a
// role on. An unknown user gives an empty list. Each Role has Role and
// Project set.
func (c *Client) UserPackages(ctx context.Context, user string) ([]Role, error) {
	if err := ValidUser(user); err != nil {
		return nil, err
	}
	pairs, err := c.pairs(ctx, "user_packages", user)
	if err != nil {
		return nil, err
	}
	out := make([]Role, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, Role{Role: p[0], Project: p[1]})
	}
	return out, nil
}

// PackageRoles calls package_roles(project). The JSON ownership field holds
// the same data and needs no XML-RPC quota. Each Role has Role and User set.
func (c *Client) PackageRoles(ctx context.Context, project string) ([]Role, error) {
	if err := ValidName(project); err != nil {
		return nil, err
	}
	pairs, err := c.pairs(ctx, "package_roles", project)
	if err != nil {
		return nil, err
	}
	out := make([]Role, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, Role{Role: p[0], User: p[1]})
	}
	return out, nil
}

// pairs calls a method whose answer is an array of [string, string]. Any
// other shape is registry.ErrMalformed: the API is undocumented and a change
// must show up as a gap, not as half a list.
func (c *Client) pairs(ctx context.Context, method, arg string) ([][2]string, error) {
	v, err := c.call(ctx, method, arg)
	if err != nil {
		return nil, err
	}
	if v.Kind != KArray {
		return nil, fmt.Errorf("pypi: %w: %s answer is not an array", registry.ErrMalformed, method)
	}
	out := make([][2]string, 0, len(v.Array))
	for _, item := range v.Array {
		if item.Kind != KArray || len(item.Array) != 2 || item.Array[0].Kind != KString || item.Array[1].Kind != KString {
			return nil, fmt.Errorf("pypi: %w: %s item is not a pair of strings", registry.ErrMalformed, method)
		}
		out = append(out, [2]string{item.Array[0].Str, item.Array[1].Str})
	}
	return out, nil
}

func (c *Client) call(ctx context.Context, method, arg string) (Value, error) {
	if c.P == nil {
		return Value{}, ErrNoXMLRPC
	}
	if err := c.waitTurn(ctx); err != nil {
		return Value{}, err
	}
	r, err := c.P.Post(ctx, c.base()+"/pypi", map[string]string{"Content-Type": "text/xml"}, callBody(method, arg))
	if r != nil {
		c.noteLimit(r.Header.Get("Ratelimit"))
	}
	if err := registry.Check(r, err); err != nil {
		return Value{}, fmt.Errorf("pypi: %s: %w", method, err)
	}
	if IsClientChallenge(r.Body) {
		return Value{}, fmt.Errorf("pypi: %s: %w", method, ErrChallenge)
	}
	v, err := DecodeResponse(r.Body)
	if err != nil {
		return Value{}, fmt.Errorf("pypi: %s: %w", method, err)
	}
	return v, nil
}

// callBody builds a methodCall with one string parameter. The argument is
// already validated, and is escaped anyway.
func callBody(method, arg string) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version='1.0'?><methodCall><methodName>")
	b.WriteString(method)
	b.WriteString("</methodName><params><param><value><string>")
	_ = xml.EscapeText(&b, []byte(arg))
	b.WriteString("</string></value></param></params></methodCall>")
	return b.Bytes()
}
