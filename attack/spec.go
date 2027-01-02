// Package attack attacks an application from its own tests.
//
// A green run means that these attacks did not succeed. It does not mean that
// the application is secure.
package attack

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/synt0x-lab/gohardenx/access"
)

// Marker is replaced in a request body by a value that is unique to each
// attack. If that value can be read back later, the write went through.
const Marker = "GOHARDENX-MARKER"

// Tail is the name under which the rest of the path is given for a pattern
// that ends in a slash, such as "GET /files/".
const Tail = "..."

// Anonymous is the name of the visitor without a login. It is always part of
// the attack and must not be listed among the actors.
const Anonymous = "anonymous"

// Spec describes the application under attack.
type Spec struct {
	Target Target
	// Routes lists every route of the application, for example from
	// route.Mux. A route that is missing here is not noticed, except with guard.WithRules: that knows
	// its routes, and the test fails if one is missing here. Only Handler can see it.
	Routes []string
	Actors []Actor
	// LoginCheck is a route without placeholders that shows each signed-in
	// actor their own Actor.Sees. It proves that a login is alive. It may be
	// empty if every actor has their own.
	LoginCheck string
	Rules      access.Rules
	// Hosts are the names under which the application is opened. With them, the attacks also ask for
	// other hosts, and expect that these are refused. The first one is the host of all other requests,
	// unless the Target has one. Leave it out if the application answers for every host on purpose, for
	// example because a proxy checks it.
	Hosts []string
	// Requests adds bodies and other details to single routes.
	Requests map[string]Request
	// Objects says how to create each kind of object named in the rules.
	Objects map[string]Object
	// Refusals returns the pages that turn the named actor away without an
	// error status. The login page is known and need not be listed. An answer
	// must equal a page as a whole. The function is called twice, and only what
	// differs between the two calls may differ in the answer, so render a page
	// with a new random token each time if the real one has one. If a text differs
	// from both, it is called more often, until a page has the same text there. For InvalidSession, it
	// is called with Anonymous.
	Refusals func(actor string) []Refusal
	// NotChecked leaves out checks of the answers, for example because a proxy in
	// front of the application adds a header. Check is Headers, Cookies, NoStore,
	// SlowClients, GroupMembers or the name of a header: X-Content-Type-Options,
	// X-Frame-Options (which also stands for frame-ancestors), Content-Security-Policy or
	// Referrer-Policy. The report always lists what was skipped.
	//
	// SlowClients: whether the server ends connections of slow clients. Skip it if a proxy in front of
	// the server waits for them, or if the server cannot use connections in memory.
	//
	// GroupMembers: whether each group has a second user who can own such an object. Skip it if
	// no group can have two users.
	NotChecked []NotChecked
	// Exceptions accept single findings for a limited time.
	Exceptions []Exception
	// LeftOut names routes that are not attacked on purpose, and why. Each must be in
	// Routes and must not have a rule. The report always lists them, also when it is green.
	//
	// With guard.WithRules, every route needs a rule. If this test reads the same rules, a route here may
	// have one, and the report and the Snapshot show it as a rule that nothing checked. For that, the
	// guard must also serve the LoginCheck, because the attacks must know it before they begin.
	//
	// Write the list by hand. If it is computed, a new route may be left out and nobody notices.
	// Then set Snapshot: it reports each new route, also one that is left out.
	LeftOut []LeftOut
	// Sessions says how logins end, one entry for each kind of login. Only what is set is
	// attacked. The report lists the rest.
	Sessions []Session
	// Races are limits that must also hold for requests at the same moment, such as the last ticket.
	Races []Race
	// Log returns everything that the application has logged since it started. At the end, the log must not
	// have a login, a password, a CSRF token or a secret code that the attacks sent:
	//
	//	Log: func() ([]byte, error) { return os.ReadFile(logFile) }
	//
	// It is called many times while the application runs. So if the log is in memory, guard it with a mutex: a
	// bytes.Buffer alone is not safe. If the log is written through a buffer, flush that first. It must be the log of
	// this application alone, and nothing may empty it in between.
	//
	// The password of a login form is known if Request.PasswordIn names its field. Three things are
	// not known, so nobody looks for them: a password that only Login or NewUser uses, a token in
	// the body of an answer, and what the application creates and never shows, such as the hash of a
	// password. Nothing shorter than 12 characters is looked for, so use passwords in the test
	// that are longer.
	//
	// Everything that Auth adds to a request counts as a login, if it is not the same for all users. If
	// some of it is no secret, such as a header with the number of a tenant, accept that finding with an
	// Exception.
	Log func() ([]byte, error)
	// Snapshot is a file with what each user can do on each route, such as
	// "testdata/permissions.json". If a run differs from it, the test fails and shows the
	// difference. So a rule and the code that become wrong together do not go unnoticed.
	// Only a run with GOHARDENX_UPDATE=snapshot writes it, and only if nothing else is wrong.
	// Read it line by line the first time: what is wrong in it stays unnoticed.
	//
	// It also shows what is switched off in package guard. With guard.WithRules in front of the
	// application, or of a part of it, Run fails without a Snapshot. It cannot see the guard with
	// Loopback, or behind a handler that gives the request a new context. Set it there yourself. Prove
	// and ProveRoutes do not ask for it.
	Snapshot string
	// Baseline is a file with findings that an application has already, such as
	// "testdata/baseline.json". The report still counts them, and the test only fails for
	// others. GOHARDENX_UPDATE=baseline creates it, for a year at most. After that, the same
	// removes what was fixed, and never adds a finding, except for attacks that are new in a
	// version of GoHardenX. A finding that is not found any more fails the test until then.
	Baseline string
	// Trace records whether code that took the place of a defence was reached. Only Prove
	// and ProveRoutes use it. In the complete application, it must stay empty.
	Trace *Trace
}

// NotChecked is a check that is left out, and why. Use keyed literals: more fields may be added.
type NotChecked struct {
	Check  string // see Spec.NotChecked
	Reason string
}

// Refusal is a complete answer that turns somebody away.
type Refusal struct {
	Status   int // 0 means 200
	Location string
	Body     string
}

// Actor is one way to be signed in: a user together with the kind of login.
// Most users need one actor. A user with a session and an API token, or with a
// login before and after the second factor, needs one actor for each, with the
// same User and different roles.
type Actor struct {
	// Name is unique among the actors.
	Name string
	// Role is what the rules call this actor. Give a weaker login its own role,
	// such as "read token" or "before the second factor": access.SignedIn and
	// access.Owner without WithRole let every login in.
	Role string
	// User is the user who signs in, by default Name. Objects belong to users,
	// so all actors of one user own the same objects. An actor who may not use a
	// route is also attacked on an object of their own user.
	User string
	// Groups are other owners whose objects this actor may use like own ones, such as a team.
	// Name them in Owners of each kind of object that a group can own; New then gets the name of
	// the group. The actor is tried on an object of another user, of another group, and of another
	// user in the same group, if somebody like that can own one. So let two users be in each group,
	// and somebody outside it. A group must not have the name of a user.
	// An actor without the groups of the user, such as a token for personal data only, leaves them out.
	Groups []string
	// LoginCheck replaces Spec.LoginCheck for this actor.
	LoginCheck string
	// Login signs the actor in and returns the new credentials. It must sign in
	// anew each time: it is called again whenever the last login may have ended or
	// changed, which is after every request that writes.
	//
	// That is often, hundreds of times for a larger application. A real password
	// hash takes most of the time then. So let Login create the session directly,
	// with the function that the application calls after the password was checked,
	// and return its cookie. Test the login form on its own route.
	//
	// The text of an error is withheld from the report, except that of Printable.
	Login func() (Auth, error)
	// Sees is a text that LoginCheck shows to this user only, such as an e-mail
	// address. Only actors of the same user may have the same text. It must not
	// be secret.
	Sees string
}

// Auth adds credentials to a request.
type Auth func(*http.Request) error

// Params holds the values of placeholders by name.
type Params map[string]string

// Object describes one kind of object.
type Object struct {
	// New creates a fresh object that belongs to the named user and contains
	// the marker in a field that can be read back. The owner is an Actor.User,
	// which is the name of the actor if User is empty, or a group that Owners names.
	// New returns the values of the placeholders, and other values for Request.Header
	// and Request.Query, such as a version. If the kind has no owner, ignore the name.
	New func(owner, marker string) (Params, error)
	// Missing holds values that belong to no object, under the names that New uses. Whoever is
	// refused must get the same answer for them as for a real object, unless the rule reveals
	// existence or the actor may use Read. Rules with an owner need it. If none of the names is
	// used by a request, their result is inconclusive. Where another rule names the object, the
	// report lists the routes for which it lacks. A name that New does not return is listed too.
	//
	// Give it the form of a real one, such as a valid UUID. Otherwise the application may refuse
	// it for its form, and that looks like a sign that the other object exists.
	Missing Params
	// Read is the route that shows the marker. It is used after an attack to
	// see whether the data changed. If only a list shows the object, as with API tokens, name the
	// list, and let its rule be access.Owner. Then lists are checked for it too. With guard.WithRules,
	// that rule also needs an Off for "owner" on this route, because the address names no object.
	Read string
	// ReadAs is the Name of the actor who uses Read. By default it is the first
	// one in Actors whose User is the owner, so list a user's full login first.
	ReadAs string
	// Owners names the users (Actor.User) and the groups (Actor.Groups) who can own such an
	// object, in any order. By default all users can, and no group. If both can, both are attacked.
	Owners []string
}

// Request adds details to the requests of one route.
type Request struct {
	Body Body
	// Params fills placeholders that no object fills.
	Params Params
	// Header and Query add headers and query parameters, also when the route is
	// used as Read or as LoginCheck. In their values, Marker is replaced as in the
	// body, and {key} by the value that a placeholder of that name would get:
	//
	//	Header: map[string]string{"If-Match": `"{version}"`}
	//
	// Cookie, Authorization and Host cannot be set, because they belong to the
	// login. What Auth sets wins over Header.
	Header map[string]string
	Query  map[string]string
	// CountsViews says that a GET on this route counts views or stores the time of the
	// last one. A change of numbers and times is then accepted, and listed. A change of
	// other text is still reported, except for some English words that belong to a
	// counter or a time, such as "3 views" or "last opened". Other languages are not
	// known: if "soha" becomes a date, that is a change of text. Then let New return an
	// object that was opened once already, or use an Exception. A state that is stored as a number, such as
	// status 1 that becomes 2, looks like a counter, so do not set it there.
	CountsViews bool
	// Token adds a CSRF token to the request.
	Token Token
	// Shows is a text that appears in the body or the headers of a successful
	// response and in no other. It is the proof where no marker is visible.
	Shows string
	// RedirectIn names parameters that say where to go after the request, if they have
	// other names than the usual ones, such as next, url or return_to. They are tried in
	// the query, in a form, and as fields at the top of a JSON object, but not inside another
	// field. If the Body has such a field, its value is replaced.
	RedirectIn []string
	// Extra lists fields that this request must not be able to set, such as the role of the
	// user or the owner of a new object. Each is added to the Body, and Read shows whether it
	// was stored. GoHardenX does not guess such fields, so without Extra this is not tried.
	Extra []Extra
	// AccountIn is the field of Body that holds the name of an account, such as an e-mail
	// address. The answer must then not tell whether the account exists. Body must be a form or a
	// JSON object with this field at its top, and the account must exist.
	//
	//	"POST /login": {
	//		Body:      attack.JSON(map[string]string{"email": "anna@example.test", "password": password}),
	//		AccountIn: "email", PasswordIn: "password",
	//	},
	//
	// The request is sent up to 12 times for the account, and as often for an invented one of the same
	// form, without a login and after all other attacks. If the answer is a redirect, the page behind
	// it is compared too. A registration or a password reset can have AccountIn as well: they then create
	// an account, or send mails.
	AccountIn string
	// PasswordIn is the field that holds the password. A wrong one is sent in it, up to 12 times
	// for the account, and the right one twice before that, to show that the account exists. Leave it
	// empty on a form without a password, such as a password reset.
	//
	// The application may lock the account, and it stays locked after the test. If the answer is 429,
	// raise the limit in the test.
	PasswordIn string
	// MaxBody is the largest body in bytes that this route may take. The attack sends more
	// and counts how much the application reads. It needs attack.Handler and a Body, and is
	// not tried without MaxBody. Set it a little above the limit in your code.
	MaxBody int64
}

// Extra is a field that a request must not be able to set. If the attack succeeds, the user
// keeps what it set until the test ends, so these are tried last.
//
//	attack.Extra{Field: "admin", Value: true, Read: "GET /me", Shows: `"admin":true`}
//
// A field can also say whose the object is, such as its owner. Then use the name or the ID of
// one of Actors as the Value, put Marker into the Body, and let Read be a page where each user
// sees their own objects. All other Actors open Read too: if one of them has the object only
// with the field, the attack succeeded.
type Extra struct {
	// Field is the name in the JSON object or in the form.
	Field string
	// Value is what the attack sends: a text, a number, or true.
	Value any
	// Read is a GET route that shows the field to the same user afterwards, or the object to
	// its new owner.
	Read string
	// Shows is a text that Read contains only if the field was set.
	Shows string
}

// Body is a request body. In Data, Marker is replaced wherever it occurs, and {key} by the
// value that a placeholder of that name would get, so that the ID of a fresh object can
// be in the body:
//
//	attack.Body{ContentType: "application/json", Data: `{"ticketId": {ticketId}, "name": "{name}"}`}
//	attack.JSON(map[string]string{"token": "{token}"})
//	attack.Form(url.Values{"ticket": {"{ticketId}"}})
//
// Without quotes in JSON, the value must be a number, true, false or null. JSON cannot
// write that, so use Data for a number. Texts in JSON and in a simple form are encoded.
// In any other body, a value may have only English letters, digits and . _ ~ -.
//
// A key is a name in braces without spaces. If the body needs such a text itself, give it
// as a value: Params: attack.Params{"name": "{name}"}.
type Body struct {
	ContentType string
	Data        string
	err         error
}

// Form returns the body of a submitted HTML form.
func Form(v url.Values) Body {
	return Body{ContentType: "application/x-www-form-urlencoded", Data: v.Encode()}
}

// JSON returns v encoded as JSON.
func JSON(v any) Body {
	b, err := json.Marshal(v)
	return Body{ContentType: "application/json", Data: string(b), err: err}
}

func (b Body) withMarker(marker string) string {
	return strings.ReplaceAll(b.Data, Marker, marker)
}
