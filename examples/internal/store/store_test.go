package store

import "testing"

func TestStore(t *testing.T) {
	s := New()
	s.rounds = 1
	anna := s.AddUser("anna", "anna@example.test", "user", "correct-horse")
	s.AddUser("ben", "ben@example.test", "user", "")
	for _, tt := range []struct {
		name, password string
		ok             bool
	}{{"anna", "correct-horse", true}, {"anna", "wrong", false}, {"anna", "", false}, {"ben", "", false}, {"nobody", "", false}} {
		if _, ok := s.SignIn(tt.name, tt.password); ok != tt.ok {
			t.Errorf("SignIn(%q, %q) = %v", tt.name, tt.password, ok)
		}
	}
	token := s.StartSession(anna)
	if u, ok := s.SessionUser(token); !ok || u.Name != "anna" {
		t.Error("the session is not that of anna")
	}
	for k, v := range s.sessions {
		v.expires = v.expires.Add(-SessionLife)
		s.sessions[k] = v
	}
	if _, ok := s.SessionUser(token); ok {
		t.Error("an old session is alive")
	}
	token = s.StartSession(anna)
	s.EndSession(token)
	if _, ok := s.SessionUser(token); ok {
		t.Error("the session survives its end")
	}
}
