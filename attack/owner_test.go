package attack

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/gohardenx/access"
)

// Fields that decide whose the thing is.

const addItem, editItem, listItems, seeItem = "POST /items", "PATCH /items/{id}", "GET /items", "GET /items/{id}"

type item struct {
	ID    int    `json:"id"`
	Owner string `json:"owner"`
	Title string `json:"title"`
}

// shop is an application where everybody has items. set stores what the request sent, and says
// how it answers.
type shop struct {
	set   func(it *item, title, owner string) int
	sees  func(name string, it item) bool // whose items the list has; their own if nil
	list  func(all []item) []item         // changes the list
	form  bool
	write string // the route with the Extra
	read  string
	value string
	shows string
	quota int // items that anna may add
	edit  func(*Spec)
}

func takesOwner(it *item, title, owner string) int {
	if it.Title = title; owner != "" {
		it.Owner = owner
	}
	return http.StatusCreated
}

func ownOnly(it *item, title, _ string) int { it.Title = title; return http.StatusCreated }

func (o shop) spec() Spec {
	a := newTiny()
	var items []*item
	if o.sees == nil {
		o.sees = func(name string, it item) bool { return it.Owner == name }
	}
	add := func(owner, title string) *item {
		it := &item{ID: len(items) + 1, Owner: owner, Title: title}
		items = append(items, it)
		return it
	}
	for _, name := range []string{"anna", "ben", "root"} {
		add(name, "first")
	}
	body := func(r *http.Request) (title, owner string) {
		if o.form {
			_ = r.ParseForm()
			return r.PostForm.Get("title"), r.PostForm.Get("owner")
		}
		in := item{}
		_ = json.NewDecoder(r.Body).Decode(&in)
		return in.Title, in.Owner
	}
	find := func(r *http.Request) *item {
		if n, _ := strconv.Atoi(r.PathValue("id")); n > 0 && n <= len(items) && o.sees(who(r), *items[n-1]) {
			return items[n-1]
		}
		return nil
	}
	added := 0
	a.HandleFunc(addItem, a.in(func(w http.ResponseWriter, r *http.Request) {
		title, owner := body(r)
		if added++; o.quota > 0 && added > o.quota {
			w.WriteHeader(http.StatusConflict)
			return
		}
		it := item{Owner: who(r)}
		status := o.set(&it, title, owner)
		if it.Title != "" {
			add(it.Owner, it.Title)
		}
		w.WriteHeader(status)
	}))
	a.HandleFunc(editItem, a.in(func(w http.ResponseWriter, r *http.Request) {
		it := find(r)
		if it == nil || it.Owner != who(r) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		title, owner := body(r)
		w.WriteHeader(o.set(it, title, owner))
	}))
	a.HandleFunc(listItems, a.in(func(w http.ResponseWriter, r *http.Request) {
		out := []item{}
		for _, it := range items {
			if o.sees(who(r), *it) {
				out = append(out, *it)
			}
		}
		if o.list != nil {
			out = o.list(out)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	a.HandleFunc(seeItem, a.in(func(w http.ResponseWriter, r *http.Request) {
		it := find(r)
		if it == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "no such page")
			return
		}
		_ = json.NewEncoder(w).Encode(it)
	}))
	s := a.spec()
	s.Routes, s.LoginCheck = a.Routes(), "GET /me"
	s.Objects = map[string]Object{"item": {New: func(owner, marker string) (Params, error) {
		return Params{"id": strconv.Itoa(add(owner, marker).ID)}, nil
	}, Missing: Params{"id": "99999"}, Read: seeItem}}
	s.Rules[addItem], s.Rules[listItems] = access.SignedIn, access.SignedIn
	s.Rules[editItem], s.Rules[seeItem] = access.Owner("item"), access.Owner("item")
	o.write = o.route()
	e := Extra{Field: "owner", Value: "ben", Read: o.read, Shows: `"owner":"ben"`}
	if e.Read == "" {
		e.Read = listItems
	}
	if o.value != "" {
		e.Value = o.value
	}
	if o.shows != "" {
		e.Shows = o.shows
	}
	q := Request{Body: JSON(record{"title": Marker})}
	if o.form {
		q.Body = Form(url.Values{"title": {Marker}})
	}
	s.Requests[addItem], s.Requests[editItem] = q, q
	q.Extra = []Extra{e}
	s.Requests[o.write] = q
	if o.edit != nil {
		o.edit(&s)
	}
	return s
}

func (o shop) route() string {
	if o.write == "" {
		return addItem
	}
	return o.write
}

func newest(n int) func([]item) []item {
	return func(all []item) []item { return all[max(0, len(all)-n):] }
}

// whatAbout returns what the report says about the route with the Extra: the ID, "?" for
// INCONCLUSIVE, "list" for a doubt, "" for held, or "silent". Other routes do not count.
func (o shop) whatAbout(r *report) string {
	route := o.route()
	for _, f := range r.findings {
		if f.route == route && f.id == extraField {
			return f.id
		}
	}
	for _, f := range r.findings {
		if f.route == route && f.verdict == inconclusive {
			return "?"
		}
	}
	if len(r.extraDoubt) > 0 {
		return "list"
	}
	s := o.spec()
	q := s.Requests[route]
	q.Extra = nil
	s.Requests[route] = q
	if check(s).heldOn[route] == r.heldOn[route] {
		return "silent"
	}
	return ""
}

func TestExtraGivesAway(t *testing.T) {
	everybody := func(string, item) bool { return true }
	adminToo := func(name string, it item) bool { return it.Owner == name || name == "root" }
	const toBen = "with the field owner, GET /items shows what the request sent to ben, and never without it. The sender no longer sees it"
	for name, tt := range map[string]struct {
		app  shop
		want string
		text string
	}{
		"created for somebody else":            {shop{set: takesOwner}, extraField, toBen},
		"the same in a form":                   {shop{set: takesOwner, form: true}, extraField, toBen},
		"root sees everything":                 {shop{set: takesOwner, sees: adminToo}, extraField, toBen},
		"in random order":                      {shop{set: takesOwner, list: mixed}, extraField, toBen},
		"only the newest":                      {shop{set: takesOwner, list: newest(1)}, extraField, toBen},
		"given away":                           {shop{set: takesOwner, write: editItem}, extraField, toBen},
		"given away, and no longer found":      {shop{set: takesOwner, write: editItem, read: seeItem}, extraField, "GET /items/{id} shows what the request sent to ben"},
		"given away in a form, and not found":  {shop{set: takesOwner, write: editItem, read: seeItem, form: true}, extraField, "and then GET /items/{id} as ben (credentials omitted)"},
		"stored, although the answer says no":  {shop{set: func(it *item, title, owner string) int { takesOwner(it, title, owner); return refusedIf(owner) }}, extraField, "shows what the request sent to ben, and never without it\n"},
		"another status, and it is given away": {shop{set: func(it *item, title, owner string) int { takesOwner(it, title, owner); return okIf(owner) }}, extraField, toBen},
		"ben comes first": {shop{set: takesOwner, edit: func(s *Spec) {
			s.Actors[0], s.Actors[1] = s.Actors[1], s.Actors[0]
		}}, extraField, "POST /items as anna, with owner in the body, and then GET /items as ben"},
		"shared with ben": {shop{set: func(it *item, title, owner string) int {
			if it.Title = title; owner != "" {
				it.Owner = "anna,ben"
			}
			return http.StatusCreated
		}, sees: func(name string, it item) bool { return slices.Contains(strings.Split(it.Owner, ","), name) }}, extraField, "shows what the request sent to ben, and never without it\n"},

		"ben gets it anyway": {shop{set: func(it *item, title, owner string) int {
			if it.Title = title; owner != "" || it.Owner == "ben" {
				it.Title += " vip"
			}
			return http.StatusCreated
		}, write: editItem, read: seeItem, shows: ` vip"`, edit: func(s *Spec) {
			s.Actors[0], s.Actors[1] = s.Actors[1], s.Actors[0]
		}}, extraField, "PATCH /items/{id} as anna, with owner in the body"},

		// Correct applications.
		"ignored":                       {shop{set: ownOnly}, "", ""},
		"ignored in a form":             {shop{set: ownOnly, form: true}, "", ""},
		"ignored, root sees everything": {shop{set: ownOnly, sees: adminToo}, "", ""},
		"ignored, one list for all":     {shop{set: ownOnly, sees: everybody, shows: `"owner":"nobody"`}, "list", "nobody ever saw"},
		"ignored, only the newest":      {shop{set: ownOnly, list: newest(1)}, "", ""},
		"ignored, the newest of all":    {shop{set: ownOnly, sees: everybody, list: newest(1), shows: `"owner":"nobody"`}, "list", "nobody ever saw"},
		"ignored, in random order":      {shop{set: ownOnly, list: mixed}, "", ""},
		"ignored for an existing one":   {shop{set: ownOnly, write: editItem}, "", ""},
		"refused":                       {shop{set: func(it *item, title, owner string) int { return refuses(it, title, owner, http.StatusBadRequest) }}, "", ""},
		"refused for an existing one":   {shop{set: func(it *item, title, owner string) int { return refuses(it, title, owner, http.StatusForbidden) }, write: editItem}, "", ""},
		"refused with a page":           {shop{set: func(it *item, title, owner string) int { return refuses(it, title, owner, http.StatusOK) }}, "list", "the answer was 200 instead of 201"},
		"everybody in turn":             {shop{set: inTurn(0)}, "list", ""},
		"everybody in turn, ben first":  {shop{set: inTurn(1)}, "list", ""},
		// Never held.
		"nobody of the test has it":           {shop{set: takesOwner, value: "carol"}, "?", "is gone\n"},
		"nobody has it, and it is not found":  {shop{set: takesOwner, value: "carol", write: editItem, read: seeItem}, "?", "is gone\n"},
		"root sees it, but also the ordinary": {shop{set: takesOwner, value: "carol", sees: adminToo}, "?", "no other actor sees it either"},
		"refused, and no longer found": {shop{set: func(it *item, title, owner string) int {
			if it.Title = title; owner != "" {
				it.Owner = "nobody"
			}
			return refusedIf(owner)
		}, write: editItem, read: seeItem}, "?", "Read of an Extra shows nothing"},
		"Read fails afterwards": {shop{set: func(it *item, title, owner string) int {
			if it.Title = title; owner != "" {
				it.Title = "broken"
			}
			return http.StatusCreated
		}, list: func(all []item) []item {
			if slices.ContainsFunc(all, func(it item) bool { return it.Title == "broken" }) {
				panic("broken")
			}
			return all
		}}, "?", "Read of an Extra shows nothing"},
		"nobody has it, not found, another status": {shop{set: func(it *item, title, owner string) int {
			takesOwner(it, title, owner)
			return map[bool]int{true: http.StatusOK, false: http.StatusAccepted}[owner == ""]
		}, value: "carol", write: editItem, read: seeItem}, "?", "is gone\n"},
		"every second one fails": {shop{set: failsEverySecond(takesOwner)}, "?", "is gone, and that could not be repeated"},
		"every second one fails, and both see it": {shop{set: failsEverySecond(func(it *item, title, owner string) int {
			if it.Title = title; owner != "" {
				it.Owner = "anna,ben"
			}
			return http.StatusCreated
		}), sees: func(name string, it item) bool { return slices.Contains(strings.Split(it.Owner, ","), name) }}, "list", "another actor saw what was sent with it, and that could not be repeated"},
		"it cannot be repeated": {shop{set: takesOwner, quota: 8}, "?", "is gone, and that could not be repeated"},
	} {
		for i := range 3 {
			seed(i)
			r := check(tt.app.spec())
			if got := tt.app.whatAbout(r); got != tt.want || !strings.Contains(r.String(), tt.text) {
				t.Errorf("%s: want %q with %q, got %q:\n%s", name, tt.want, tt.text, got, r)
				break
			}
		}
	}
}

// failsEverySecond stores nothing and answers 500 to every second request with an owner.
func failsEverySecond(set func(*item, string, string) int) func(*item, string, string) int {
	n := 0
	return func(it *item, title, owner string) int {
		if owner != "" {
			if n++; n%2 == 0 {
				return http.StatusInternalServerError
			}
		}
		return set(it, title, owner)
	}
}

// inTurn ignores the field, and gives every second item to ben.
func inTurn(n int) func(*item, string, string) int {
	return func(it *item, title, _ string) int {
		if n++; n%2 == 0 {
			it.Owner = "ben"
		}
		it.Title = title
		return http.StatusCreated
	}
}

func mixed(all []item) []item {
	chance.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	return all
}

func refusedIf(owner string) int {
	return map[bool]int{true: http.StatusCreated, false: http.StatusForbidden}[owner == ""]
}
func okIf(owner string) int {
	return map[bool]int{true: http.StatusCreated, false: http.StatusOK}[owner == ""]
}

func refuses(it *item, title, owner string, status int) int {
	if owner != "" {
		return status
	}
	return ownOnly(it, title, owner)
}

// A list that shows some items only is no finding, whoever happens to see one.
func TestExtraGivesAwayByChance(t *testing.T) {
	some := func(all []item) []item {
		return slices.DeleteFunc(all, func(item) bool { return chance.IntN(2) == 0 })
	}
	for i := range 100 {
		seed(i)
		o := shop{set: ownOnly, sees: func(string, item) bool { return true }, list: some, shows: `"owner":"nobody"`}
		if r := check(o.spec()); o.whatAbout(r) == extraField {
			t.Fatalf("run %d: false alarm:\n%s", i, r)
		}
	}
}
