package attack

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Race is a limit that must also hold for requests at the same moment, such as the last ticket, or a
// coupon that is valid once. The attack sends 20 requests at once, in ten rounds or more, and each
// round has a limit of its own. Use keyed literals: more fields may be added.
//
//	attack.Race{
//		Route: "POST /events/{id}/tickets", Actors: []string{"ben", "carol"}, Most: 1,
//		New: func() (attack.Params, attack.Body, error) {
//			id, err := db.NewEvent(1) // with one seat
//			return attack.Params{"id": id}, attack.Body{}, err
//		},
//		Count: func(p attack.Params) (int, error) { return db.TicketsOf(p["id"]) },
//	}
//
// If the application uses a database, let it keep as many connections open as requests come at once. In
// database/sql, that is SetMaxIdleConns(20). Otherwise each round opens new ones, and they may run out.
type Race struct {
	// Route is a route in Routes, such as "POST /events/{id}/tickets". The ordinary attacks try it
	// as well, so it also needs a rule. If the request needs a CSRF token or a header, that stands in Requests.
	Route string
	// Actors are the names of those who send the requests, by turns. Each must be allowed to use the
	// route: one request of each is sent alone first, and must take effect. Anonymous can be one of them.
	// If a CSRF token is good for one request only, each request gets its own from the page in Token.
	// If the application has a limit for each user as well, name several.
	Actors []string
	// Most is how many of the requests may take effect, from 1 to 19. For a larger limit, let New
	// use up the rest of it.
	Most int
	// New creates a fresh limit, such as an event with one seat. It returns the values of the placeholders
	// and the Body. An empty Body stands for the one in Requests. It must return another limit each
	// time. If it resets one that is always the same, let it return a new number in Params, too. If each
	// request needs a key of its own, such as one against repeated requests, write Marker there.
	New func() (Params, Body, error)
	// Count says how often a request took effect on the limit that New returned with these Params. Count
	// the effects, such as tickets, payments or messages, and read them from the database, not
	// from the answers. Do not look only at the state at the end: a code that was accepted twice is one
	// used code, and a payment that was returned twice is one returned payment. If the effect comes more
	// than a moment after the answer, for example from a queue, let Count wait for it.
	Count func(p Params) (int, error)
}

const (
	raceRequests = 20 // at once
	raceRounds   = 10 // that say something
	mostRounds   = 20
)

// gatePause is how long the gate waits for one more request.
const gatePause = 100 * time.Millisecond

// latePause is how long an effect may come after the answer.
const latePause = 100 * time.Millisecond

// invalidRace says what is wrong with an entry of Spec.Races, or nothing.
func (r *runner) invalidRace(at int) string {
	race := r.spec.Races[at]
	p, err := parsePattern(race.Route)
	switch {
	case err != nil || p.method == "":
		return "Route must be a method and a path, such as \"POST /events/{id}/tickets\""
	case !r.isListed(p):
		return "Route is not in Routes: " + p.String()
	case slices.ContainsFunc(r.spec.LeftOut, func(l LeftOut) bool {
		return slices.ContainsFunc(l.Routes, func(s string) bool {
			q, err := parsePattern(s)
			return err == nil && (q == p || q == p.withMethod(""))
		})
	}):
		return "LeftOut leaves its Route out: " + p.String() + "; remove it from one of the two"
	case len(race.Actors) == 0:
		return "it needs Actors, who send the requests"
	case race.Most < 1 || race.Most >= raceRequests:
		return fmt.Sprintf("Most must be between 1 and %d, because %d requests are sent at once; let New use up the rest of a larger limit", raceRequests-1, raceRequests)
	case race.New == nil:
		return "it needs New, which creates a fresh limit for each round"
	case race.Count == nil:
		return "it needs Count, which says how many requests took effect; the answers do not tell that"
	}
	for i, name := range race.Actors {
		if name != Anonymous && r.actor(name) == nil {
			return "Actors names an unknown actor"
		}
		if slices.Contains(race.Actors[:i], name) {
			return "Actors names " + name + " twice"
		}
	}
	return ""
}

// attackRaces runs after the ordinary attacks. Those on logins come later, because they may lock an account.
func (r *runner) attackRaces() {
	kind := r.kind
	defer func() { r.kind = kind }()
	for i, race := range r.spec.Races {
		if p, _ := parsePattern(race.Route); r.only == nil || r.only[p.String()] {
			r.kind = besideSession
			r.attackRace(p, i)
		}
	}
}

// limitName names one of the limits, also if a route has several.
func (r *runner) limitName(at int) string {
	race := r.spec.Races[at]
	p, _ := parsePattern(race.Route)
	name := fmt.Sprintf("%s, at most %d", p, race.Most)
	if slices.ContainsFunc(r.spec.Races[:at], func(other Race) bool {
		q, _ := parsePattern(other.Route)
		return p == q && race.Most == other.Most
	}) {
		name += fmt.Sprintf(", number %d in Races", at+1)
	}
	return name
}

// raceLimit is what New returned for one round.
type raceLimit struct {
	plan   plan
	params Params // as New returned them
	values Params // of the request
}

func (r *runner) attackRace(p pattern, at int) {
	race := r.spec.Races[at]
	words := fmt.Sprintf("more than %d took effect", race.Most)
	if _, which, several := strings.Cut(r.limitName(at), ", number "); several {
		words += " of the limit with number " + which
	}
	fail := func(prob *problem) { r.undecided(p, *prob, "") }
	if runtime.GOMAXPROCS(0) == 1 {
		note(&r.report.raceOneCPU, p.String())
	}
	note(&r.report.raced, p.String())
	used := map[string]bool{} // the limits so far
	each := map[string]bool{} // actors who need a CSRF token for each request
	for _, name := range race.Actors {
		limit, prob := r.newLimit(p, race, used)
		if prob != nil {
			fail(prob)
			return
		}
		sent, prob := r.raceAlone(race, limit, name)
		if prob == nil {
			each[name], prob = r.raceTokens(p, race, used, sent, name)
		}
		if prob != nil {
			r.undecided(p, *prob, name)
			return
		}
	}

	over := func(count, round int, answers map[string]int) {
		f := proven(limitOverrun, p.String())
		f.what = []string{words}
		f.evidence = words + ", when " + strconv.Itoa(raceRequests) + " requests came at the same moment"
		f.aside = fmt.Sprintf("Count said %d in round %d. The answers were %s", count, round, inNumbers(answers))
		f.repeat = fmt.Sprintf("%d times %s at once, by turns as %s, on a limit that New created (credentials omitted)", raceRequests, p, strings.Join(race.Actors, ", "))
		f.actors = slices.Clone(race.Actors)
		r.report.add(f, "", "", 0)
	}
	all := map[string]int{} // answers
	var sent []raceLimit    // one for each round
	valid := 0
	fewest := raceRequests // judged in a valid round
	for valid < raceRounds && raceRounds-valid <= mostRounds-len(sent) {
		limit, prob := r.newLimit(p, race, used)
		if prob != nil {
			fail(prob)
			return
		}
		requests, prob := r.raceRequests(race, limit, each)
		if prob != nil {
			fail(prob)
			return
		}
		sent = append(sent, limit)
		answers, judged := map[string]int{}, 0
		for i, res := range r.atOnce(p, requests) {
			name := "no answer"
			if res.failed == nil {
				name = strconv.Itoa(res.status)
			}
			answers[name]++
			all[name]++
			if r.judgedLimit(p, race.Actors[i%len(race.Actors)], res) {
				judged++
			}
		}
		count, prob := countOf(race, limit)
		switch {
		case prob != nil:
			fail(prob)
			return
		case count > race.Most:
			over(count, len(sent), answers)
			return
		case count == race.Most && judged > race.Most:
			valid, fewest = valid+1, min(fewest, judged)
		}
	}
	// What a request began may come to its end only after the answer.
	sleep(latePause)
	for i, limit := range sent {
		count, prob := countOf(race, limit)
		if prob != nil {
			fail(prob)
			return
		}
		if count > race.Most {
			over(count, i+1, all)
			return
		}
	}
	if valid < raceRounds {
		fail(&problem{title: "too few rounds of requests at the same moment say something", reason: fmt.Sprintf("%d of %d did, and %d are needed. One does if as many requests took effect as Most says, "+
			"and more than that were judged: an error of the server, 401, 408, 425, 429 and no answer do not count. All answers were %s. "+
			"Look for the reason of the errors, such as a rate limit, or a database with fewer open connections than requests", valid, len(sent), raceRounds, inNumbers(all))})
		return
	}
	r.report.hold(p.String(), false)
	held := r.limitName(at)
	if fewest < raceRequests {
		held += fmt.Sprintf(" (in one round, only %d of the %d requests came so far)", fewest, raceRequests)
	}
	note(&r.report.raceHeld, held)
	if first := r.userOf(race.Actors[0]); first != "" && !slices.ContainsFunc(race.Actors, func(name string) bool { return r.userOf(name) != first }) {
		note(&r.report.raceOneUser, fmt.Sprintf("%s (%s)", p, first))
	}
}

// inNumbers lists answers, the most frequent first.
func inNumbers(answers map[string]int) string {
	names := slices.SortedFunc(maps.Keys(answers), func(a, b string) int { return cmp.Or(answers[b]-answers[a], strings.Compare(a, b)) })
	for i, name := range names {
		names[i] = fmt.Sprintf("%s: %d", name, answers[name])
	}
	return strings.Join(names, ", ")
}

// newLimit calls New, and makes sure that nothing took effect on that limit before.
func (r *runner) newLimit(p pattern, race Race, used map[string]bool) (raceLimit, *problem) {
	params, body, err := race.New()
	if err != nil {
		return raceLimit{}, &problem{title: "no fresh limit could be created", reason: explain("New in Races returned an error", err)}
	}
	if body.err != nil {
		return raceLimit{}, &problem{title: "the request body cannot be built", reason: "the value given to attack.JSON in New of Races cannot be encoded"}
	}
	id := fmt.Sprintf("%q %q %q", params, body.ContentType, body.Data) // the keys of a map are sorted
	if used[id] {
		return raceLimit{}, &problem{title: "New in Races returned the same limit twice",
			reason: "the Params and the Body were the same as before, so what Count says may belong to another round; create a new limit each time, or return a new number in Params if New resets it"}
	}
	used[id] = true
	limit := raceLimit{plan: plan{pattern: p, request: r.requestFor(p), fresh: params}, params: maps.Clone(params)}
	pl := &limit.plan
	if body != (Body{}) {
		pl.request.Body = body
	}
	pl.request.Params = maps.Clone(pl.request.Params)
	if pl.request.Params == nil {
		pl.request.Params = Params{}
	}
	maps.Copy(pl.request.Params, params)
	if prob := r.invalidToken(pl.request); prob != nil {
		return limit, prob
	}
	values, missing := pl.resolve(nil)
	if missing != "" {
		return limit, &problem{title: "nothing fills {" + missing + "}", reason: "return it from New in Races, or set Request.Params"}
	}
	limit.values = values
	var prob *problem
	if pl.request.Body, prob = pl.request.Body.fill(values); prob != nil {
		return limit, prob
	}
	count, prob := countOf(race, limit)
	if prob == nil && count != 0 {
		prob = &problem{title: "a fresh limit in Races was used before",
			reason: fmt.Sprintf("Count said %d before any request was sent; New must create a new limit each time, and Count must count only what belongs to it", count)}
	}
	return limit, prob
}

func countOf(race Race, limit raceLimit) (int, *problem) {
	n, err := race.Count(maps.Clone(limit.params))
	if err != nil {
		return 0, &problem{title: "nobody knows how many requests took effect", reason: explain("Count in Races returned an error", err)}
	}
	return n, nil
}

// raceSender is an actor who is ready to send.
type raceSender struct {
	session session
	request Request
}

// raceReady signs an actor in, and gets the CSRF token if there is one.
func (r *runner) raceReady(limit raceLimit, name string) (raceSender, *problem) {
	s, prob := r.signIn(name, false)
	if prob != nil {
		return raceSender{s, limit.plan.request}, prob
	}
	s, request, prob := r.withToken(limit.plan, cell{name: name}, s)
	return raceSender{s, request}, prob
}

// raceSend sends one request alone, and says how often it took effect.
func (r *runner) raceSend(race Race, limit raceLimit, by raceSender) (count, status int, prob *problem) {
	kind := r.kind
	r.kind = inRace
	res, prob := r.send(by.session, limit.plan.pattern, limit.values, by.request, newMarker())
	r.kind = kind
	if prob != nil {
		return 0, res.status, prob
	}
	count, prob = countOf(race, limit)
	return count, res.status, prob
}

// raceAlone is the control: one request must take effect, once.
func (r *runner) raceAlone(race Race, limit raceLimit, name string) (raceSender, *problem) {
	by, prob := r.raceReady(limit, name)
	if prob != nil {
		return by, prob
	}
	count, status, prob := r.raceSend(race, limit, by)
	switch {
	case prob != nil:
		return by, prob
	case count == 0:
		return by, &problem{title: "one request alone took no effect", status: status,
			reason: "Count said 0 after it, so many at once would prove nothing. This actor must be allowed to use the route, the request may need a Body, and Count must see what it does"}
	case count != 1:
		return by, &problem{title: "one request alone counts more than once", status: status,
			reason: fmt.Sprintf("Count said %d after it, so it counts something else than how many requests took effect", count)}
	}
	return by, nil
}

// raceTokens finds out how the requests of an actor get CSRF tokens, because one that is refused for its
// token never comes to the limit, and its status does not tell. If the one that was sent works again on
// another limit, all can have the same. Otherwise each needs its own (each is true), and then the oldest
// of them must still work after the others were given out.
func (r *runner) raceTokens(p pattern, race Race, used map[string]bool, sent raceSender, name string) (each bool, prob *problem) {
	if sent.session.token == "" {
		return false, nil
	}
	limit, prob := r.newLimit(p, race, used)
	if prob != nil {
		return false, prob
	}
	again := raceSender{sent.session, limit.plan.request}
	if t := again.request.Token; t.Header == "" {
		again.request.Body = t.inBody(again.request.Body, sent.session.token)
	}
	count, _, prob := r.raceSend(race, limit, again)
	if prob != nil || count == 1 {
		return false, prob
	}
	if limit, prob = r.newLimit(p, race, used); prob != nil {
		return true, prob
	}
	var oldest raceSender
	for i := range (raceRequests + len(race.Actors) - 1) / len(race.Actors) { // as many as in a round
		by, prob := r.raceReady(limit, name)
		if prob != nil {
			return true, prob
		}
		if i == 0 {
			oldest = by
		}
	}
	count, status, prob := r.raceSend(race, limit, oldest)
	if prob == nil && count != 1 {
		prob = &problem{title: "too few CSRF tokens work at the same time", status: status,
			reason: "a token is good for one request, and the first one no longer works after the page gave out as many as a round needs. So requests of this user at the same moment are refused for their token, and nothing shows whether the limit " +
				"holds. Keep more tokens in the test, or name an actor in Actors who needs none, such as one with an API token"}
	}
	return true, prob
}

// raceRequests prepares all requests of one round, so that nothing else happens when they are sent. The
// actors in each get a CSRF token for each request.
func (r *runner) raceRequests(race Race, limit raceLimit, each map[string]bool) ([]*http.Request, *problem) {
	by := make([]raceSender, raceRequests)
	for i := range by {
		name := race.Actors[i%len(race.Actors)]
		if i >= len(race.Actors) && !each[name] {
			by[i] = by[i-len(race.Actors)]
			continue
		}
		var prob *problem
		if by[i], prob = r.raceReady(limit, name); prob != nil {
			return nil, prob
		}
	}
	out := make([]*http.Request, raceRequests)
	for i := range out {
		var prob *problem
		if out[i], prob = r.unsent(by[i].session, limit.plan.pattern, limit.values, by[i].request); prob != nil {
			return nil, prob
		}
	}
	return out, nil
}

// unsent returns the request that send would send.
func (r *runner) unsent(s session, p pattern, params Params, request Request) (*http.Request, *problem) {
	var out *http.Request
	target, kind := r.spec.Target, r.kind
	r.spec.Target.do = func(req *http.Request) exchange { out = req; return exchange{} }
	r.kind = inRace
	defer func() { r.spec.Target, r.kind = target, kind }()
	_, prob := r.send(s, p, params, request, newMarker())
	return out, prob
}

// atOnce sends all requests at the same moment.
func (r *runner) atOnce(p pattern, requests []*http.Request) []exchange {
	out := make([]exchange, len(requests))
	ran := r.spec.Trace.during(func() {
		g, start := newGate(len(requests)), make(chan struct{})
		var all sync.WaitGroup
		for i, req := range requests {
			pass := sync.OnceFunc(func() { g.arrived <- struct{}{} })
			if r.spec.Target.addr == "" && req.Body != http.NoBody {
				req.Body = &gated{req.Body, g, pass}
			}
			all.Go(func() {
				<-start
				defer pass() // whoever is refused before the body keeps nobody waiting
				out[i] = r.spec.Target.do(req)
			})
		}
		close(start)
		all.Wait()
	})
	if r.report.ran[inRace] == nil {
		r.report.ran[inRace] = ranOn{}
	}
	r.report.ran[inRace].add(p.String(), ran)
	for _, res := range out {
		r.secrets.given(res)
	}
	return out
}

// gate lets nobody read a body until all have asked for theirs. Then each request is past the checks that
// come before the body, such as that of the login, and they begin the rest together.
type gate struct {
	arrived chan struct{}
	open    chan struct{}
}

func newGate(n int) *gate {
	g := &gate{make(chan struct{}, n), make(chan struct{})}
	go func() {
		defer close(g.open)
		for range n {
			select {
			case <-g.arrived:
			case <-time.After(gatePause): // the others wait for one that waits here, for example for a lock
				return
			}
		}
	}()
	return g
}

type gated struct {
	io.ReadCloser
	gate *gate
	pass func()
}

func (b *gated) Read(p []byte) (int, error) {
	b.pass()
	<-b.gate.open
	return b.ReadCloser.Read(p)
}

// judgedLimit reports whether the application got so far with this request that it asked for the limit, as
// far as the answer tells.
func (r *runner) judgedLimit(p pattern, name string, res exchange) bool {
	if res.failed != nil || cannotJudge(res.status) {
		return false
	}
	out := outcome{exchange: res, path: p.path}
	if name == Anonymous {
		return true
	}
	turnedAway := res.status == http.StatusUnauthorized || r.redirectsToLogin(out) || res.status < 300 && r.isRefusal(out, Anonymous)
	return !turnedAway
}
