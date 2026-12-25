package attack

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Printable returns an error whose text the report may show, for errors from
// Login, New and Auth. The text of every other error is withheld, because it may
// hold a password or a token. That includes cause, which may be nil, and any
// error that wraps this one:
//
//	return nil, attack.Printable("the database has no table for sessions", err)
func Printable(text string, cause error) error { return &printable{text: text, cause: cause} }

type printable struct {
	text  string
	cause error
}

func (p *printable) Error() string { return p.text }
func (p *printable) Unwrap() error { return p.cause }

// explain adds the printable part of an error to a sentence of a report.
func explain(sentence string, err error) string {
	var p *printable
	if errors.As(err, &p) {
		return fmt.Sprintf("%s: %s", sentence, oneLine(p.text))
	}
	var v *panicked
	if errors.As(err, &v) {
		what, _, _ := strings.Cut(sentence, " returned an error")
		return what + " " + v.Error()
	}
	return sentence + "; its text is withheld, because it may hold secrets (see attack.Printable)"
}

// panicked stands for a panic in a function of the Spec. Go would print the value and end the
// whole test binary. The value may hold secrets, so only its type is kept.
type panicked struct{ kind string }

func (p *panicked) Error() string {
	return "panicked with a " + p.kind + "; its text is withheld, because it may hold secrets"
}

// caught turns a panic into an error. A test that f stops, as t.FailNow does, still stops.
func caught(f func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = &panicked{fmt.Sprintf("%T", v)}
		}
	}()
	return f()
}

// caught returns the Spec with functions that do not panic. stopped is called if Refusals does,
// which cannot return an error.
func (s Spec) caught(stopped func(error)) Spec {
	s.Actors = slices.Clone(s.Actors)
	for i := range s.Actors {
		login := s.Actors[i].Login
		if login == nil {
			continue
		}
		s.Actors[i].Login = func() (Auth, error) {
			var auth Auth
			err := caught(func() (err error) { auth, err = login(); return err })
			if auth == nil || err != nil {
				return nil, err
			}
			return func(r *http.Request) error { return caught(func() error { return auth(r) }) }, nil
		}
	}
	s.Objects = maps.Clone(s.Objects)
	for kind, o := range s.Objects {
		if create := o.New; create != nil {
			o.New = func(owner, marker string) (params Params, err error) {
				err = caught(func() (err error) { params, err = create(owner, marker); return err })
				return params, err
			}
			s.Objects[kind] = o
		}
	}
	if refusals := s.Refusals; refusals != nil {
		s.Refusals = func(actor string) (pages []Page) {
			if err := caught(func() error { pages = refusals(actor); return nil }); err != nil {
				stopped(err)
				return nil
			}
			return pages
		}
	}
	return s
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
