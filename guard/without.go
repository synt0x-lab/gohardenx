package guard

import (
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/synt0x-lab/gohardenx/internal/seam"
)

// The code in this file is only for attack.Without. In a program, nothing calls it, and taken is empty.

// The three parts of a rule that a test can take out.
const (
	signIn = "sign-in"
	roles  = "roles"
	owner  = "owner"
)

func init() { seam.Without = without }

// without returns a copy of the handler that has one defence less.
func without(h http.Handler, defence string, ran func()) (http.Handler, error) {
	g, ok := h.(*handler)
	switch {
	case !ok:
		return nil, errors.New("the handler must be the one that guard returned, without anything around it")
	case defence == timing:
		return nil, errors.New("the time limits are those of the server, so give attack.Server an http.Server without them")
	case g.routes == nil && !known(defence):
		return nil, fmt.Errorf("WithoutRules has no defence %q; it has headers, cache, host, csrf and body", defence)
	case !known(defence) && defence != signIn && defence != roles && defence != owner:
		return nil, fmt.Errorf("WithRules has no defence %q; it has headers, cache, host, csrf, body, sign-in, roles and owner", defence)
	case !known(defence) && !g.asksFor[defence]:
		return nil, fmt.Errorf("no rule needs %q, so there is nothing to take out", defence)
	case defence == host && g.hosts == nil:
		return nil, errors.New("Basics.Hosts is empty, so there is no \"host\" to take out")
	case g.offEverywhere[defence]:
		return nil, fmt.Errorf("%q is switched off everywhere, so there is nothing to take out", defence)
	case g.taken[defence] != nil:
		return nil, fmt.Errorf("%q was taken out before", defence)
	}
	c := *g
	c.taken = map[string]func(){defence: ran}
	maps.Copy(c.taken, g.taken)
	return &c, nil
}

// asksFor adds the parts of a rule that this gate checks.
func (one *gate) asksFor(all map[string]bool) {
	if one.nobody || one.anyone || one.handler {
		return
	}
	all[signIn] = true
	all[owner] = all[owner] || len(one.kinds) > 0
	all[roles] = all[roles] || len(one.roles) > 0
	for _, list := range one.owners {
		all[roles] = all[roles] || list != nil
	}
}

// again decides once more, without the parts that a test has taken out, after the whole rule has refused
// a user. Only if that lets the request in, it tells the test: where another part refuses it as well, an
// attack cannot notice the loss. An error is no refusal of one of the parts, and nothing takes it out.
func (one *gate) again(r *http.Request, u User, taken map[string]func(), status int, err error) (int, error) {
	skip := map[string]bool{}
	for _, name := range []string{signIn, roles, owner} {
		if taken[name] != nil && (name != signIn || u.ID == "") { // only a visitor lacks a login
			skip[name] = true
		}
	}
	if len(skip) == 0 || err != nil {
		return status, err
	}
	if status, err = one.allows(r, u, skip); status != http.StatusOK {
		return status, err
	}
	for name := range skip {
		// With two parts taken out, one of them may be enough, and the other one has done nothing.
		if len(skip) == 1 || one.needs(r, u, skip, name) {
			taken[name]()
		}
	}
	return http.StatusOK, nil
}

// needs reports whether the loss of a part has something to do with it that a request gets in: it is
// enough alone, or nothing works without it.
func (one *gate) needs(r *http.Request, u User, skip map[string]bool, name string) bool {
	if status, _ := one.allows(r, u, map[string]bool{name: true}); status == http.StatusOK {
		return true
	}
	others := maps.Clone(skip)
	delete(others, name)
	status, _ := one.allows(r, u, others)
	return status != http.StatusOK
}
