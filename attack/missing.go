package attack

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Missing must belong to no object. If it names a real one of somebody else, that and a
// foreign object are the same, and the comparison would always hold.

// checkMissing reads the object in Missing once for each kind, as everybody who can own
// one or may read all of them. An object that belongs to none of them is not noticed.
func (r *runner) checkMissing(p pattern, kind string) {
	o := r.spec.Objects[kind]
	read, err := parsePattern(o.Read)
	if o.Read == "" || err != nil {
		return
	}
	of := plan{pattern: read, request: r.requestFor(read)}
	if !slices.ContainsFunc(of.keys(), func(k string) bool { return o.Missing[k] != "" }) {
		return // a list, or a page that says nothing about one object
	}
	owners := r.ownersOf(kind)
	if len(owners) == 0 {
		return
	}
	marker := newMarker()
	fresh, err := o.New(owners[0], marker)
	if err != nil {
		return // reported by the attacks
	}
	missing := maps.Clone(fresh)
	if missing == nil {
		missing = Params{}
	}
	maps.Copy(missing, o.Missing)

	first := r.readerOf(kind, owners[0])
	readers := []string{first}
	rule, ok := r.readRule(kind)
	for _, a := range r.spec.Actors {
		if ok && r.readsForeign(rule, a.Name) || slices.ContainsFunc(owners, func(o string) bool {
			return r.relationOf(a.Name, o).own() && a.Name == r.readerOf(kind, o)
		}) {
			note(&readers, a.Name)
		}
	}
	get := func(name string, params Params) (exchange, bool) {
		s, prob := r.signIn(name, true)
		if prob != nil {
			return exchange{}, false
		}
		res, prob := r.read(s, kind, params)
		return res, prob == nil && res.status < 300
	}
	real, ok := get(first, fresh)
	if !ok || !real.shows(marker, fresh) {
		return // reported by the attacks
	}
	for _, name := range readers {
		res, ok := get(name, missing)
		if !ok {
			continue
		}
		if sameObject(real.body, res.body, marker) {
			r.undecided(p, problem{title: "Missing of " + kind + " names an object that exists", global: true, status: res.status,
				reason: "Read shows it to " + name + ", with the same fields as a fresh one; so nothing would tell whether a foreign object differs from a missing one"}, "")
			return
		}
		note(&r.report.missingUnsure, kind)
	}
}

// sameObject is true only if both answers are JSON with the same fields of the same types,
// and the field with the marker has a text in the other too. In HTML, a page that says
// that there is no such object can have the same elements.
func sameObject(fresh, other, marker string) bool {
	var a, b any
	if json.Unmarshal([]byte(fresh), &a) != nil || json.Unmarshal([]byte(other), &b) != nil {
		return false
	}
	marked := false
	var same func(a, b any) bool
	same = func(a, b any) bool {
		switch a := a.(type) {
		case map[string]any:
			b, ok := b.(map[string]any)
			if !ok || len(a) != len(b) {
				return false
			}
			for k := range a {
				if v, ok := b[k]; !ok || !same(a[k], v) {
					return false
				}
			}
			return true
		case string:
			text, ok := b.(string)
			if strings.Contains(a, marker) {
				marked = true
				return ok && text != ""
			}
			return ok
		default:
			return fmt.Sprintf("%T", a) == fmt.Sprintf("%T", b)
		}
	}
	_, object := a.(map[string]any)
	return object && same(a, b) && marked
}
