package attack

import (
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Values of a fresh object in the body. A {key} is written the way the type of the body
// asks for, so that the server reads exactly the value.

// keyInBody is a name in braces. JSON such as {"a":1} is none, nor is {{.Name}}.
var keyInBody = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// plainValue needs no encoding in any text format.
var plainValue = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

type bodyKind int

const (
	otherBody bodyKind = iota
	jsonBody
	formBody
)

func (b Body) kind() bodyKind {
	kind, _, err := mime.ParseMediaType(b.ContentType)
	switch {
	case err != nil:
		return otherBody
	case kind == "application/json" || strings.HasSuffix(kind, "+json"):
		return jsonBody
	case kind == formType:
		return formBody
	}
	return otherBody
}

// keys lists the names in the body in their order.
func (b Body) keys() []string {
	var out []string
	_, _ = b.replace(func(name string, _ bool) (string, *problem) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
		return "", nil
	})
	return out
}

// fill replaces every {key}. A value is not looked at again, so one that has braces stays
// as it is.
func (b Body) fill(values Params) (Body, *problem) {
	if len(b.keys()) == 0 {
		return b, nil
	}
	data, prob := b.replace(func(name string, quoted bool) (string, *problem) {
		v := values[name]
		switch b.kind() {
		case formBody:
			return v, nil // replace encodes it
		case jsonBody:
			if quoted {
				return jsonText(v), nil
			}
			if !json.Valid([]byte(v)) || strings.TrimSpace(v) != v || strings.ContainsAny(v[:1], `"[{`) {
				return "", &problem{title: "the value of {" + name + "} cannot stand in the body",
					reason: "it stands outside of quotes in JSON, and is no number, true, false or null; for a text, write \"{" + name + "}\" with the quotes"}
			}
			return v, nil
		}
		if !plainValue.MatchString(v) {
			return "", &problem{title: "the value of {" + name + "} cannot stand in the body",
				reason: "only JSON and simple forms can be encoded here; in any other body, a value may have only English letters, digits and . _ ~ -"}
		}
		return v, nil
	})
	if prob != nil {
		return b, prob
	}
	if b.kind() == jsonBody && !json.Valid([]byte(data)) {
		return b, &problem{title: "the body is not valid JSON", reason: "after its keys were filled, it cannot be read; " +
			`write {"id": {id}} for a number and {"id": "{id}"} for a text`}
	}
	b.Data = data
	return b, nil
}

// replace calls value for each key. The second argument says whether a key in JSON stands
// inside of quotes.
func (b Body) replace(value func(name string, quoted bool) (string, *problem)) (string, *problem) {
	var failed *problem
	in := func(text string, quoted bool) string {
		return keyInBody.ReplaceAllStringFunc(text, func(k string) string {
			v, prob := value(k[1:len(k)-1], quoted)
			if failed == nil {
				failed = prob
			}
			return v
		})
	}
	var out strings.Builder
	switch b.kind() {
	case jsonBody:
		for rest := b.Data; rest != ""; {
			i := strings.IndexByte(rest, '"')
			if i < 0 {
				out.WriteString(in(rest, false))
				break
			}
			end := i + 1
			for end < len(rest) && rest[end] != '"' {
				if rest[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(rest))
			out.WriteString(in(rest[:i], false))
			out.WriteString(in(rest[i:end], true))
			rest = rest[end:]
		}
	case formBody:
		// The keys may be encoded already, as Form does it.
		for i, pair := range strings.Split(b.Data, "&") {
			if i > 0 {
				out.WriteByte('&')
			}
			name, text, equals := strings.Cut(pair, "=")
			for j, part := range []string{name, text} {
				if j == 1 && !equals {
					break
				}
				if j == 1 {
					out.WriteByte('=')
				}
				plain, _ := url.QueryUnescape(part) // empty if it is not encoded well
				if !keyInBody.MatchString(plain) {
					out.WriteString(part)
					continue
				}
				out.WriteString(url.QueryEscape(in(plain, false)))
			}
		}
	default:
		out.WriteString(in(b.Data, false))
	}
	return out.String(), failed
}

// jsonText returns the text as it stands between the quotes.
func jsonText(s string) string {
	b, _ := json.Marshal(s) // a string cannot fail
	return string(b[1 : len(b)-1])
}

// jsonField is a field at the top of a JSON object, and where its value stands in Data.
type jsonField struct {
	name       string
	start, end int
}

// fields returns the fields at the top of a JSON object, also before its keys are filled.
func (b Body) fields() []jsonField {
	if !b.isObject() {
		return nil
	}
	data := b.withoutKeys()
	d := json.NewDecoder(strings.NewReader(data))
	_, _ = d.Token() // isObject has read all of it
	var out []jsonField
	for d.More() {
		t, _ := d.Token()
		name, _ := t.(string)
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return out
		}
		end := int(d.InputOffset())
		out = append(out, jsonField{name, end - len(value), end})
	}
	return out
}

// isObject reports whether the body is a JSON object, once its keys are filled.
func (b Body) isObject() bool {
	if b.kind() != jsonBody {
		return false
	}
	var object map[string]json.RawMessage
	return json.Unmarshal([]byte(b.withoutKeys()), &object) == nil && object != nil
}

// withoutKeys puts a number of the same length in the place of each key, so that Data can be
// read as JSON, and everything stays where it is.
func (b Body) withoutKeys() string {
	out, _ := b.replace(func(name string, _ bool) (string, *problem) { return strings.Repeat("1", len(name)+2), nil })
	return out
}

// withTexts sets fields at the top of a JSON object. One that is there gets the new value.
func (b Body) withTexts(names []string, value func(i int) string) Body {
	there, added := b.fields(), ""
	texts := map[int]string{}
	for i, name := range names {
		text, _ := json.Marshal(value(i))
		found := false
		for k, f := range there {
			if strings.EqualFold(f.name, name) { // encoding/json does not look at the case either
				texts[k], found = string(text), true
			}
		}
		if !found {
			field, _ := json.Marshal(name)
			added += string(field) + ":" + string(text) + ","
		}
	}
	for k, f := range slices.Backward(there) {
		if text, ok := texts[k]; ok {
			b.Data = b.Data[:f.start] + text + b.Data[f.end:]
		}
	}
	if len(there) == 0 {
		added = strings.TrimSuffix(added, ",")
	}
	b.Data = "{" + added + strings.TrimSpace(b.Data)[1:]
	return b
}
