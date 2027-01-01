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
// Login, New and Auth. Of every other error, the report shows only the type, because the
// text may hold a password or a token. That includes cause, which may be nil, and any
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
	return sentence + " of type " + strings.Join(typesOf(err), ", ") + "; its text is withheld, because it may hold secrets. " +
		"Look at it with t.Log there, or return attack.Printable"
}

// typesOf names the types of an error and of those that it wraps, from the outside to the inside.
func typesOf(err error) []string {
	const most = 8
	var out []string
	var add func(error)
	add = func(err error) {
		if err == nil || len(out) == most {
			return
		}
		out = append(out, fmt.Sprintf("%T", err))
		switch e := err.(type) { //nolint:errorlint // each layer is looked at
		case interface{ Unwrap() error }:
			add(e.Unwrap())
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				add(inner)
			}
		}
	}
	add(err)
	return out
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
		s.Actors[i].Login = caughtLogin(s.Actors[i].Login)
	}
	s.Sessions = slices.Clone(s.Sessions)
	for i := range s.Sessions {
		one := &s.Sessions[i]
		if create := one.NewUser; create != nil {
			one.NewUser = func(name string) (a Actor, err error) {
				err = caught(func() (err error) { a, err = create(name); return err })
				a.Login = caughtLogin(a.Login)
				return a, err
			}
		}
		one.Disable, one.TakeRole, one.Expire = caughtChange(one.Disable), caughtChange(one.TakeRole), caughtChange(one.Expire)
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
	s.Races = slices.Clone(s.Races)
	for i := range s.Races {
		one := &s.Races[i]
		if create := one.New; create != nil {
			one.New = func() (params Params, body Body, err error) {
				err = caught(func() (err error) { params, body, err = create(); return err })
				return params, body, err
			}
		}
		if count := one.Count; count != nil {
			one.Count = func(p Params) (n int, err error) {
				err = caught(func() (err error) { n, err = count(p); return err })
				return n, err
			}
		}
	}
	if read := s.Log; read != nil {
		s.Log = func() (text []byte, err error) {
			err = caught(func() (err error) { text, err = read(); return err })
			return text, err
		}
	}
	if refusals := s.Refusals; refusals != nil {
		s.Refusals = func(actor string) (pages []Refusal) {
			if err := caught(func() error { pages = refusals(actor); return nil }); err != nil {
				stopped(err)
				return nil
			}
			return pages
		}
	}
	return s
}

func caughtLogin(login func() (Auth, error)) func() (Auth, error) {
	if login == nil {
		return nil
	}
	return func() (Auth, error) {
		var auth Auth
		err := caught(func() (err error) { auth, err = login(); return err })
		if auth == nil || err != nil {
			return nil, err
		}
		return func(r *http.Request) error { return caught(func() error { return auth(r) }) }, nil
	}
}

func caughtChange(change func(string) error) func(string) error {
	if change == nil {
		return nil
	}
	return func(user string) error { return caught(func() error { return change(user) }) }
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
