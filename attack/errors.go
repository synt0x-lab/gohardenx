package attack

import (
	"errors"
	"fmt"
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
	return sentence + "; its text is withheld, because it may hold secrets (see attack.Printable)"
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
