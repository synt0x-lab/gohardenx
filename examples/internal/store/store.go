// Package store keeps the users, notes and sessions of the samples in memory.
package store

import (
	"cmp"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"sync"
	"time"
)

// SessionLife is how long a login lasts.
const SessionLife = time.Hour

// A User has an account. Role is "user" or "admin".
type User struct {
	ID                int
	Name, Email, Role string
	salt, hash        []byte
}

// A Note belongs to one user.
type Note struct {
	ID, Owner int
	Text      string
}

type session struct {
	user    int
	expires time.Time
}

// Store is safe for concurrent use. It returns copies.
type Store struct {
	rounds   int
	mu       sync.Mutex
	users    map[int]User
	notes    map[int]Note
	sessions map[[sha256.Size]byte]session // by the hash of the token
	lastID   int
}

// New returns an empty store that hashes passwords in 600,000 rounds.
func New() *Store {
	return &Store{rounds: 600_000, users: map[int]User{}, notes: map[int]Note{}, sessions: map[[sha256.Size]byte]session{}}
}

func (s *Store) hash(password string, salt []byte) []byte {
	h, err := pbkdf2.Key(sha256.New, password, salt, s.rounds, sha256.Size)
	if err != nil {
		panic(err) // only for sizes that FIPS mode rejects
	}
	return h
}

// AddUser returns the number of the new account. Without a password, nobody can sign
// in to it with the form.
func (s *Store) AddUser(name, email, role, password string) int {
	u := User{Name: name, Email: email, Role: role}
	if password != "" {
		u.salt = make([]byte, 16)
		_, _ = rand.Read(u.salt)
		u.hash = s.hash(password, u.salt)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastID++
	u.ID = s.lastID
	s.users[u.ID] = u
	return u.ID
}

// SignIn checks a password. An unknown name costs the same time as a wrong password.
func (s *Store) SignIn(name, password string) (User, bool) {
	s.mu.Lock()
	var found User
	for _, u := range s.users {
		if u.Name == name {
			found = u
		}
	}
	s.mu.Unlock()
	ok := subtle.ConstantTimeCompare(s.hash(password, found.salt), found.hash) == 1
	return found, ok
}

// StartSession returns a new token for the user.
func (s *Store) StartSession(user int) string {
	token := rand.Text()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sha256.Sum256([]byte(token))] = session{user, time.Now().Add(SessionLife)}
	return token
}

// EndSession forgets the token.
func (s *Store) EndSession(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sha256.Sum256([]byte(token)))
}

// SessionUser returns the user that the token belongs to.
func (s *Store) SessionUser(token string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, ok := s.sessions[sha256.Sum256([]byte(token))]
	if !ok || !time.Now().Before(found.expires) {
		return User{}, false
	}
	u, ok := s.users[found.user]
	return u, ok
}

// Users returns every user in the order of their numbers.
func (s *Store) Users() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sorted(s.users, func(u User) int { return u.ID })
}

// AddNote returns the number of the new note.
func (s *Store) AddNote(owner int, text string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastID++
	s.notes[s.lastID] = Note{s.lastID, owner, text}
	return s.lastID
}

// Note returns one note.
func (s *Store) Note(id int) (Note, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.notes[id]
	return n, ok
}

// Notes returns every note in the order of their numbers.
func (s *Store) Notes() []Note {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sorted(s.notes, func(n Note) int { return n.ID })
}

// EditNote changes the text of a note.
func (s *Store) EditNote(id int, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.notes[id]; ok {
		n.Text = text
		s.notes[id] = n
	}
}

// DeleteNote removes a note.
func (s *Store) DeleteNote(id int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.notes, id)
}

func sorted[T any](m map[int]T, id func(T) int) []T {
	out := make([]T, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b T) int { return cmp.Compare(id(a), id(b)) })
	return out
}
