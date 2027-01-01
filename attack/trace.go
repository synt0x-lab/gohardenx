package attack

import (
	"maps"
	"slices"
	"strings"
	"sync"
)

// Trace records which code ran in place of a defence. Create one in build, let the
// replacements call Ran, and put it into Spec.Trace. The zero value is ready to use, and it
// is safe for concurrent use.
//
//	trace := &attack.Trace{}
//	a.ownsNote = func(user, note) bool { trace.Ran("ownsNote"); return true }
//
// Only requests of attacks count, not those of New, Login, LoginCheck and Read, and not the
// ordinary ones of actors who may use the route. A finding about an answer, such as a missing
// header, is the exception: any request to the route counts for it.
//
// It works only if the application runs in the process of the test. Work in the background
// that calls Ran during an attack, such as a job that New started, counts as well. So Trace
// can be wrong about which code a request reached, but it never makes an attack succeed.
type Trace struct {
	mu     sync.Mutex
	ever   map[string]bool
	window map[string]bool // nil while nothing is listened to
}

// Ran says that the code called name is running in place of a defence.
func (tr *Trace) Ran(name string) {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.ever == nil {
		tr.ever = map[string]bool{}
	}
	tr.ever[name] = true
	if tr.window != nil {
		tr.window[name] = true
	}
}

// during returns what ran while f did.
func (tr *Trace) during(f func()) map[string]bool {
	if tr == nil {
		f()
		return nil
	}
	set := func(w map[string]bool) {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		tr.window = w
	}
	seen := map[string]bool{}
	set(seen)
	defer set(nil)
	f()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return maps.Clone(seen)
}

// names returns everything that ever ran.
func (tr *Trace) names() []string {
	if tr == nil {
		return nil
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return slices.Sorted(maps.Keys(tr.ever))
}

// ranOn holds the names that requests to each route reached.
type ranOn map[string]map[string]bool

func (r ranOn) add(route string, names map[string]bool) {
	if len(names) == 0 {
		return
	}
	if r[route] == nil {
		r[route] = map[string]bool{}
	}
	maps.Copy(r[route], names)
}

// all returns the names on every route.
func (r ranOn) all() []string {
	out := map[string]bool{}
	for _, names := range r {
		maps.Copy(out, names)
	}
	return slices.Sorted(maps.Keys(out))
}

// missing returns the wanted names that did not run on the route.
func (r ranOn) missing(route string, want []string) []string {
	return slices.DeleteFunc(slices.Clone(want), func(name string) bool { return r[route][name] })
}

// kind says which requests show that a finding has to do with the code in place of a
// defence. The empty kind stands for any request.
func (f *finding) kind() attackKind {
	switch {
	case f.by != "":
		return f.by
	case f.id == extraField:
		return onExtra
	case f.id == unlimitedBody:
		return onLargeBody
	case f.id == foreignRead || f.id == foreignWrite:
		return onCORS
	case f.id == foreignHostAnswered:
		return onHost
	case f.id == limitOverrun:
		return inRace
	case f.id == openRedirect:
		return onRedirect
	case slices.Contains([]string{afterLogout, afterDisable, afterTakeRole, afterOthers, afterExpire, keptSession, knownAccount}, f.id):
		return onSession
	case f.id == storedPublic:
		return signedInOnPublic
	case f.perRoute, slices.Contains([]string{slowHeaders, slowBody, slowAnswer, idleClient, secretInLog}, f.id):
		return ""
	case f.id == withoutRightCode || f.id == foreignCode:
		return withCode
	case f.id == mixedIDs:
		return withMix
	case f.id == leakingList:
		return onList
	case f.id == getWrites:
		return fromLink
	case f.id == crossSiteWrite || f.id == subdomainWrite:
		return fromForged
	}
	return onAccess
}

// ranFor returns what ran in the requests that led to a finding.
func (r *report) ranFor(f *finding) ranOn {
	if f.kind() == "" {
		return r.ranAny
	}
	return r.ran[f.kind()]
}

// ranInAttacks returns what ran in the requests of all attacks but one kind: a GET that a
// link sends comes from somebody who may use the route. An earlier check lets it through, so
// it would hide that this check stops everybody else. The same goes for the other kinds that
// such an actor sends.
func (r *report) ranInAttacks() ranOn {
	out := ranOn{}
	for kind, on := range r.ran {
		if kind == fromLink || kind.byAllowed() {
			continue
		}
		for route, names := range on {
			out.add(route, names)
		}
	}
	return out
}

func inParens(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = oneLine(n)
	}
	return "(" + strings.Join(out, ", ") + ")"
}
