package gobreakx

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// expected-0.8.json says what v0.8 finds in 0.1.8, and that everything else is as v0.7.0 found it in 0.1.7. This
// compares it with the stored results. So it needs no Docker.
func TestExpectedOfV08(t *testing.T) {
	type place struct{ Image, Spec, Attack, Route string }
	var expected struct {
		Gobreakx string `json:"gobreakx"`
		Attacks  []aim  `json:"attacks"`
		Invented struct {
			Attack string                       `json:"attack"`
			Actor  string                       `json:"actor"`
			Expect map[string]map[string]string `json:"expect"`
		} `json:"invented_session"`
		More    []place                      `json:"not_there_before"`
		Summary map[string]map[string]string `json:"summary"`
	}
	read(t, "expected-0.8.json", &expected)
	if expected.Gobreakx != version || len(expected.Attacks) != 3 || len(expected.Invented.Expect) != 2 || len(expected.Summary) != 2 {
		t.Fatalf("the file is not complete: %+v", expected)
	}
	if absent(newestFile) {
		t.Skip(newestFile + ": not measured yet")
	}
	var stored, before newestMeasurement
	read(t, newestFile, &stored)
	read(t, olderNewest, &before)
	for image, bySpec := range expected.Summary {
		for spec, want := range bySpec {
			if got := stored.Summary[image][spec]; !strings.HasPrefix(got, want+", ") {
				t.Errorf("%s, %s: %q, want %q", image, spec, got, want)
			}
		}
	}
	textOf := func(image, spec string) string { return strings.Join(stored.Reports[image][spec], "\n") }
	for _, a := range expected.Attacks {
		for image, want := range a.Expect {
			if got, _ := a.judge(run{text: textOf(image, a.Spec)}, false); got != want {
				t.Errorf("%s in the %s image: %s, want %s", a.Attack, image, got, want)
			}
		}
	}
	// No finding about a foreign host only says something if the application was asked for one, and refused.
	for image, status := range map[string]int{"vulnerable": http.StatusOK, "secure": http.StatusMisdirectedRequest} {
		if err := askedForForeign(textOf(image, hostSpec), stored.Foreign[image], "GET /api/v1/me", status); err != nil {
			t.Errorf("GHX-HOST-01 in the %s image: %v", image, err)
		}
	}
	for image, bySpec := range expected.Invented.Expect {
		for spec, want := range bySpec {
			if got := inventedIn(textOf(image, spec), expected.Invented.Attack, expected.Invented.Actor); got != want {
				t.Errorf("an invented session in the %s image, %s: %s, want %s", image, spec, got, want)
			}
		}
	}
	var more []place
	for _, o := range stored.More {
		more = append(more, place{o.Image, o.Spec, o.Attack, o.Route})
	}
	if !slices.Equal(more, expected.More) {
		t.Errorf("not there before: %+v, want %+v", more, expected.More)
	}

	// Everything else is as it was. Why a trap cannot be judged is a text in traps.json, and no result.
	var cases, casesBefore measurement
	read(t, resultFile, &cases)
	read(t, olderFile, &casesBefore)
	for _, m := range []measurement{cases, casesBefore} {
		for i := range m.Cases {
			m.Cases[i].Why = ""
		}
	}
	var newer, newerBefore newerMeasurement
	read(t, newerFile, &newer)
	read(t, olderNewer, &newerBefore)
	for what, pair := range map[string][2]any{
		"the cases":                 {cases.Cases, casesBefore.Cases},
		"the secure image":          {cases.Secure, casesBefore.Secure},
		"findings without a case":   {cases.Unexpected, casesBefore.Unexpected},
		"findings beside traps":     {cases.Beside, casesBefore.Beside},
		"the attacks of v0.2":       {newer.Attacks, newerBefore.Attacks},
		"the secure image and v0.2": {newer.Secure, newerBefore.Secure},
		"the attacks of v0.3":       {stored.Attacks, before.Attacks},
		"the wrong codes":           {stored.Codes, before.Codes},
		"the secure image and v0.3": {stored.Secure, before.Secure},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s: %+v, and before %+v", what, pair[0], pair[1])
		}
	}
}

// askedForForeign returns an error unless GHX-HOST-01 ran on the route, and each answer that the proxy saw had this status.
func askedForForeign(text string, answers map[string]int, route string, status int) error {
	if strings.Contains(text, "\nNot tried with a foreign host") || strings.Contains(text, "\nNot tried whether the application answers for a foreign host") {
		return errors.New("the report says that it did not run")
	}
	if want := fmt.Sprintf("%s: %d", route, status); len(answers) != 1 || answers[want] == 0 {
		return fmt.Errorf("the application answered for foreign hosts with %v, want only %q", answers, want)
	}
	return nil
}

func TestAskedForForeign(t *testing.T) {
	const route = "GET /a"
	refused := map[string]int{"GET /a: 421": 5}
	for name, tt := range map[string]struct {
		text    string
		answers map[string]int
		ok      bool
	}{
		"refused":             {quietReport, refused, true},
		"listed as not tried": {quietReport + "\nNot tried with a foreign host, because it may reach a route that is left out:\n  GET /a\n", refused, false},
		"without Hosts":       {quietReport + "\nNot tried whether the application answers for a foreign host. Set Spec.Hosts to its names.\n", refused, false},
		"never asked":         {quietReport, nil, false},
		"answered":            {quietReport, map[string]int{"GET /a: 200": 1}, false},
		"answered once":       {quietReport, map[string]int{"GET /a: 200": 1, "GET /a: 421": 4}, false},
		"another route":       {quietReport, map[string]int{"GET /b: 421": 5}, false},
	} {
		if err := askedForForeign(tt.text, tt.answers, route, http.StatusMisdirectedRequest); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// inventedIn says what became of the visitor with an invented session cookie. That is no attack of its own, so only
// a list of the report shows that it did not run.
func inventedIn(text, attack, actor string) string {
	for _, f := range readReport(text) {
		if !slices.Contains(f.Actors, actor) {
			continue
		}
		if f.Verdict == "broken" && f.Attack == attack {
			return broke
		}
		return inconclusive
	}
	if text == "" || strings.Contains(text, "ot tried with an invented session cookie") || strings.Contains(text, "An invented session cookie led to an error") {
		return untried
	}
	return heldOut
}

func TestInventedIn(t *testing.T) {
	const found = "BROKEN  GHX-ACCESS-01  GET /a: a visitor without a login gets in [CWE-306]\n  actors:   invalid session\n"
	for name, tt := range map[string]struct{ text, want string }{
		"found":            {found, broke},
		"another visitor":  {strings.Replace(found, "invalid session", "anonymous", 1), heldOut},
		"in doubt":         {"INCONCLUSIVE  GET /a: cannot tell success from refusal\n  actors:   invalid session\n", inconclusive},
		"held":             {quietReport, heldOut},
		"no cookie":        {quietReport + "\nNot tried with an invented session cookie: no cookie was recognized that signs an actor\nin.\n", untried},
		"some not tried":   {quietReport + "\nNot tried with an invented session cookie, because the request needs a CSRF token,\n", untried},
		"errors":           {quietReport + "\nAn invented session cookie led to an error here.\n", untried},
		"nothing measured": {"", untried},
	} {
		if got := inventedIn(tt.text, "GHX-ACCESS-01", "invalid session"); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}
