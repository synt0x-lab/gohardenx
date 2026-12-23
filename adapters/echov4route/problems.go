package echov4route

import (
	"errors"
	"slices"
	"strings"
)

// This file is the same in every adapter that has it, apart from the name of the package.

// report is translate with problems that only this framework has, one line for each. They
// go into the same sorted text.
func report(adapter string, routes []found, more []string) ([]string, error) {
	out, err := translate(adapter, routes)
	if len(more) == 0 {
		return out, err
	}
	title := adapter + ": no pattern of its own for\n  "
	if err != nil {
		more = append(more, strings.Split(strings.TrimPrefix(err.Error(), title), "\n  ")...)
	}
	slices.Sort(more)
	return out, errors.New(title + strings.Join(more, "\n  "))
}
