package gobreakx

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func expectations(t *testing.T) []expectation {
	t.Helper()
	b, err := os.ReadFile("expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Cases []expectation }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) != 53 {
		t.Fatalf("%d cases, want 53", len(doc.Cases))
	}
	return doc.Cases
}

const sample = `
gohardenx: 3 broken, 1 inconclusive, 5 checks held

BROKEN  GHX-ACCESS-04  GET /api/v1/tickets/{ticketId}: somebody gets at an object of another user [CWE-639]
  actors:   anna, ben
  status:   200

BROKEN  GHX-RULE-01  1 route has no rule that says who may use it [CWE-862]
  evidence: copy the lines

	// "/debug/" serves every method: write one entry for each, such as "GET /debug/"

BROKEN  GHX-CACHE-01  an answer with personal data may be stored [CWE-525]
  status:   200

	GET /a
	GET /b

INCONCLUSIVE  POST /api/v1/payments/notify: cannot tell success from refusal
  actors:   ben

Held by a 4xx alone:
	GET /not/a/finding
`

func TestReadReport(t *testing.T) {
	want := []finding{
		{"broken", "GHX-ACCESS-04", "GET /api/v1/tickets/{ticketId}", "somebody gets at an object of another user", "CWE-639", []string{"anna", "ben"}},
		{"broken", "GHX-RULE-01", "/debug/", "1 route has no rule that says who may use it", "CWE-862", nil},
		{"broken", "GHX-CACHE-01", "GET /a", "an answer with personal data may be stored", "CWE-525", nil},
		{"broken", "GHX-CACHE-01", "GET /b", "an answer with personal data may be stored", "CWE-525", nil},
		{"inconclusive", "", "POST /api/v1/payments/notify", "cannot tell success from refusal", "", []string{"ben"}},
	}
	got := readReport(sample)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}

	count := func(vulnerable, secure []finding) map[string]string {
		out := map[string]string{}
		for _, o := range judge(expectations(t), trapsOf(t), nil, vulnerable, secure) {
			if o.Expected == "found" || o.Expected == "missed" {
				out[o.ID] = o.Outcome + "/" + o.Signal
			} else if o.Outcome != o.Expected && !o.Trap {
				t.Errorf("%s: %s", o.ID, o.Outcome)
			}
		}
		return out
	}
	missed := map[string]string{"VA-IDOR-01": "missed/", "VA-CSRF-01": "missed/", "VA-MISC-01": "missed/", "VA-MISC-02": "missed/", "VA-INTEG-01": "missed/"}
	if got := count(nil, nil); !reflect.DeepEqual(got, missed) {
		t.Errorf("nothing found: %v", got)
	}
	// What the secure image has as well is not the case.
	if got := count(want, want); !reflect.DeepEqual(got, missed) {
		t.Errorf("the same in both: %v", got)
	}
	missed["VA-IDOR-01"], missed["VA-MISC-01"], missed["VA-INTEG-01"] = "found/", "found/", "missed/cannot tell success from refusal"
	if got := count(want, nil); !reflect.DeepEqual(got, missed) {
		t.Errorf("found: %v", got)
	}
	// One of two attacks is not enough.
	cookie := finding{Verdict: "broken", Attack: "GHX-COOKIE-01", Route: "POST /api/v1/session"}
	if got := count([]finding{cookie}, nil); got["VA-MISC-02"] != "missed/" {
		t.Errorf("one of two: %v", got)
	}
	if got := unexpected(expectations(t), want, want[3:]); len(got) != 1 || got[0].Route != "GET /a" {
		t.Errorf("unexpected: %v", got)
	}
}
