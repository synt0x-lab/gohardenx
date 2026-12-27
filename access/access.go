// Package access describes who may use which route.
//
// It holds plain data and nothing else: no functions are stored in a rule, so
// the same rules can later be written in a file or read by another language.
package access

import (
	"maps"
	"slices"
)

// Rules maps a route pattern such as "GET /notes/{id}" to its rule.
type Rules map[string]Rule

// Who names the kind of a grant.
type Who string

// The grants this version knows. A reader that meets a value it does not know
// must refuse the rule, never ignore the grant.
const (
	WhoAnyone   Who = "anyone"
	WhoSignedIn Who = "signed-in"
	WhoRole     Who = "role"
	WhoOwner    Who = "owner"
	WhoNobody   Who = "nobody"
	// WhoLink lets in whoever sends the right code of the object.
	WhoLink Who = "link"
)

// Grant is one way to be allowed. More fields may be added: use keyed literals.
type Grant struct {
	Who Who
	// Roles lists the accepted roles of a WhoRole grant.
	Roles []string
	// Object is the kind of object that a WhoOwner or a WhoLink grant is about.
	Object string
	// Code is, for a WhoLink grant, the name of the value from New that is the secret.
	Code string
	// WithRoles narrows a WhoOwner grant to owners with one of these roles. It
	// is not valid with any other grant. A reader must never ignore it.
	WithRoles []string
}

// ParamRef says which value of which kind of object fills a placeholder.
type ParamRef struct {
	Object string
	Key    string
}

// Rule says who may use a route. Any one of its grants is enough. The zero
// Rule grants nothing. More fields may be added: use keyed literals.
type Rule struct {
	Grants []Grant
	// Objects lists the kinds of object that the route works on. With exactly
	// one kind, that kind fills the placeholders that Params does not name.
	Objects []string
	// Params fills single placeholders explicitly.
	Params map[string]ParamRef
	// Reveals is true if the route may answer differently for an object of
	// somebody else than for one that does not exist.
	Reveals bool
}

var (
	// Public lets everybody in, signed in or not.
	Public = Rule{Grants: []Grant{{Who: WhoAnyone}}}
	// SignedIn lets every signed-in actor in. That includes an actor whose login
	// is not complete, for example before the second factor, and one with an
	// API token. Where those must stay out, name the roles of the others with
	// Roles, or with Owner and WithRole.
	SignedIn = Rule{Grants: []Grant{{Who: WhoSignedIn}}}
	// Nobody lets nobody in, for a route that is registered and refuses everybody,
	// such as one that answers 404 below "/api/". It stands alone: combined with
	// anything else, the rule is invalid and must let nobody in.
	Nobody = Rule{Grants: []Grant{{Who: WhoNobody}}}
)

// Roles lets users with any of the given roles in.
func Roles(roles ...string) Rule {
	return Rule{Grants: []Grant{{Who: WhoRole, Roles: slices.Clone(roles)}}}
}

// Owner lets the owner of the object in, with every login they have. The object also fills the
// placeholders of the route.
func Owner(object string) Rule {
	return Rule{Grants: []Grant{{Who: WhoOwner, Object: object}}, Objects: []string{object}}
}

// Link lets in everybody who knows the secret code of the object, signed in or not. The code is
// the value that attack.Object.New returns under this name. The request says where it stands:
// {code} in the path, in Query or in Header.
//
//	s.Rules["GET /drafts/{id}"] = access.Link("draft", "code")
//	s.Requests["GET /drafts/{id}"] = attack.Request{Query: map[string]string{"code": "{code}"}}
//
// If somebody needs no code, say so: access.AnyOf(access.Owner("draft"), access.Link("draft", "code")).
// With Public, a code protects nothing, so together they make the rule invalid. The object also
// fills the placeholders of the route.
func Link(object, code string) Rule {
	return Rule{Grants: []Grant{{Who: WhoLink, Object: object, Code: code}}, Objects: []string{object}}
}

// WithRole narrows Owner: the actor must own the object and have one of the
// given roles. Use it where not every login of the owner is enough, such as an
// API token that may only read:
//
//	access.AnyOf(access.Owner("note").WithRole("user", "write token"), access.Roles("admin"))
//
// Inside AnyOf it narrows its own branch only. On any other rule than Owner it
// makes the rule invalid, and the route becomes inconclusive. A second call
// adds roles to the list.
func (r Rule) WithRole(roles ...string) Rule {
	r.Grants = slices.Clone(r.Grants)
	for i, g := range r.Grants {
		r.Grants[i].WithRoles = append(append([]string{}, g.WithRoles...), roles...)
	}
	return r
}

// AnyOf lets in whoever at least one of the rules lets in.
func AnyOf(rules ...Rule) Rule {
	var out Rule
	for _, r := range rules {
		out.Grants = append(out.Grants, r.Grants...)
		for _, o := range r.Objects {
			out = out.On(o)
		}
		for name, ref := range r.Params {
			out = out.Param(name, ref.Object, ref.Key)
		}
		out.Reveals = out.Reveals || r.Reveals
	}
	return out
}

// On says which kind of object the route works on, without granting anything.
func (r Rule) On(object string) Rule {
	if !slices.Contains(r.Objects, object) {
		r.Objects = append(slices.Clone(r.Objects), object)
	}
	return r
}

// Param fills one placeholder from the value called key of an object. It is
// needed when the names differ or when a route uses several kinds of object.
//
// In a rule with an owner, the other kinds belong to the same owner, and an
// object of somebody else must not be reachable through the route either. For a
// value that everybody may use, such as a template, do not use Param but a
// fixed value in attack.Request.Params.
func (r Rule) Param(placeholder, object, key string) Rule {
	r.Params = maps.Clone(r.Params)
	if r.Params == nil {
		r.Params = map[string]ParamRef{}
	}
	r.Params[placeholder] = ParamRef{Object: object, Key: key}
	return r
}

// RevealsExistence accepts that outsiders can tell an object of somebody else
// from a missing one, for example by a 403 instead of a 404.
func (r Rule) RevealsExistence() Rule {
	r.Reveals = true
	return r
}
