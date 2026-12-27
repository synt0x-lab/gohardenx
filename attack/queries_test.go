package attack

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDB is a database that writes down what a driver is asked. It answers every query with the
// query itself, or with what table says.
type fakeDB struct {
	kind  string                                 // what its connections can do
	fail  func(event string) error               // or nil
	wait  func(ctx context.Context, text string) // while a query runs
	table func(text string, args []string) []string
	saw   func(event string, ctx context.Context) // or nil; what a method with a context got

	mu             sync.Mutex
	log            []string
	opened, closed int
}

func (db *fakeDB) note(event string, args ...any) error {
	db.mu.Lock()
	db.log = append(db.log, strings.TrimSpace(fmt.Sprintln(append([]any{event}, args...)...)))
	fail := db.fail
	db.mu.Unlock()
	if fail == nil {
		return nil
	}
	return fail(event)
}

func (db *fakeDB) got(event string, ctx context.Context) {
	if db.saw != nil {
		db.saw(event, ctx)
	}
}

func (db *fakeDB) sent() []string {
	db.mu.Lock()
	defer db.mu.Unlock()
	return slices.Clone(db.log)
}

func (db *fakeDB) open() (opened, closed int) {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.opened, db.closed
}

func (db *fakeDB) Driver() driver.Driver { return fakeDriver{} }

type fakeDriver struct{}

func (fakeDriver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

// abilities are the kinds of connections. A driver may lack each of the optional parts.
var abilities = []string{"full", "skips", "old", "poor", "columns", "statement checks", "only Exec", "only Query", "only resets", "only checks"}

func (db *fakeDB) Connect(ctx context.Context) (driver.Conn, error) {
	db.got("connect", ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := db.note("connect"); err != nil {
		return nil, err
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.opened++
	c := &fakeConn{db: db}
	switch db.kind {
	case "full", "skips":
		return fullConn{c}, nil
	case "old":
		return oldConn{c}, nil
	case "only Exec":
		return execConn{c}, nil
	case "only Query":
		return queryConn{c}, nil
	case "only resets":
		return resetConn{c}, nil
	case "only checks":
		return checkConn{c}, nil
	}
	return c, nil
}

type fakeConn struct {
	db     *fakeDB
	closed bool
	tx     bool
}

func (c *fakeConn) Close() error {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	if c.closed {
		panic("closed twice")
	}
	c.closed = true
	c.db.closed++
	return nil
}

func (c *fakeConn) Prepare(text string) (driver.Stmt, error) { return c.prepare(text) }

func (c *fakeConn) prepare(text string, how ...any) (driver.Stmt, error) {
	if err := c.db.note("prepare", append([]any{text}, how...)...); err != nil {
		return nil, err
	}
	s := &fakeStmt{c, text}
	switch c.db.kind {
	case "full", "skips":
		return fullStmt{s}, nil
	case "columns":
		return columnStmt{s}, nil
	case "statement checks":
		return checkStmt{s}, nil
	}
	return s, nil
}

func (c *fakeConn) Begin() (driver.Tx, error) { return c.begin("begin") }

func (c *fakeConn) begin(event string, args ...any) (driver.Tx, error) {
	if err := c.db.note(event, args...); err != nil {
		return nil, err
	}
	if c.tx {
		panic("a transaction in a transaction")
	}
	c.tx = true
	return fakeTx{c}, nil
}

type fakeTx struct{ c *fakeConn }

func (t fakeTx) Commit() error   { t.c.tx = false; return t.c.db.note("commit") }
func (t fakeTx) Rollback() error { t.c.tx = false; return t.c.db.note("rollback") }

func (c *fakeConn) run(ctx context.Context, event, text string, args any) error {
	c.db.got(event, ctx)
	if c.closed {
		panic("a closed connection is used")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := c.db.note(event, text, fmt.Sprint(args)); err != nil {
		return err
	}
	if c.db.wait != nil {
		c.db.wait(ctx, text)
	}
	return ctx.Err()
}

func (c *fakeConn) rows(text string, args []string) driver.Rows {
	if c.db.kind == "breaks" {
		return &brokenRows{}
	}
	if c.db.table != nil {
		return &fakeRows{rows: c.db.table(text, args)}
	}
	return &fakeRows{rows: []string{text + fmt.Sprint(args)}}
}

func plainArgs(args []driver.Value) []string {
	out := []string{}
	for _, a := range args {
		out = append(out, fmt.Sprint(a))
	}
	return out
}

func namedArgs(args []driver.NamedValue) []string {
	out := []string{}
	for _, a := range args {
		out = append(out, a.Name+fmt.Sprint(a.Value))
	}
	return out
}

type fakeRows struct{ rows []string }

func (*fakeRows) Columns() []string                     { return []string{"v"} }
func (*fakeRows) Close() error                          { return nil }
func (*fakeRows) ColumnTypeDatabaseTypeName(int) string { return "TEXT" }
func (r *fakeRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	dest[0], r.rows = r.rows[0], r.rows[1:]
	return nil
}

type fakeStmt struct {
	c    *fakeConn
	text string
}

func (s *fakeStmt) Close() error { return s.c.db.note("close statement") }
func (s *fakeStmt) NumInput() int {
	if strings.Contains(s.text, "{any}") {
		return -1
	}
	return strings.Count(s.text, "?")
}
func (s *fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), s.c.run(context.Background(), "stmt exec", s.text, plainArgs(args))
}
func (s *fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.c.rows(s.text, plainArgs(args)), s.c.run(context.Background(), "stmt query", s.text, plainArgs(args))
}

type point struct{ x, y int }

func checkPoint(v *driver.NamedValue) error {
	if p, ok := v.Value.(point); ok {
		v.Value = fmt.Sprintf("%d/%d", p.x, p.y)
		return nil
	}
	if v.Value == "an option" {
		return driver.ErrRemoveArgument
	}
	return driver.ErrSkip
}

type fullStmt struct{ *fakeStmt }

func (s fullStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), s.c.run(ctx, "stmt exec", s.text, namedArgs(args))
}
func (s fullStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.rows(s.text, namedArgs(args)), s.c.run(ctx, "stmt query", s.text, namedArgs(args))
}

type checkStmt struct{ *fakeStmt }

func (checkStmt) CheckNamedValue(v *driver.NamedValue) error { return checkPoint(v) }

type columnStmt struct{ *fakeStmt }

func (columnStmt) ColumnConverter(int) driver.ValueConverter { return anyValue{} }

type anyValue struct{}

func (anyValue) ConvertValue(v any) (driver.Value, error) { return fmt.Sprintf("%v by column", v), nil }

type (
	fullConn  struct{ *fakeConn }
	oldConn   struct{ *fakeConn }
	execConn  struct{ *fakeConn }
	queryConn struct{ *fakeConn }
	resetConn struct{ *fakeConn }
	checkConn struct{ *fakeConn }
)

func (c *fakeConn) exec(ctx context.Context, text string, args []driver.NamedValue) (driver.Result, error) {
	if c.db.kind == "skips" && len(args) > 0 {
		return nil, driver.ErrSkip
	}
	return driver.RowsAffected(1), c.run(ctx, "exec", text, namedArgs(args))
}

func (c *fakeConn) query(ctx context.Context, text string, args []driver.NamedValue) (driver.Rows, error) {
	if c.db.kind == "skips" && len(args) > 0 {
		return nil, driver.ErrSkip
	}
	return c.rows(text, namedArgs(args)), c.run(ctx, "query", text, namedArgs(args))
}

func (c fullConn) PrepareContext(ctx context.Context, text string) (driver.Stmt, error) {
	c.db.got("prepare", ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c.prepare(text, "with its context")
}
func (c fullConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.db.got("begin", ctx)
	return c.begin("begin", opts.Isolation, opts.ReadOnly)
}
func (c fullConn) ExecContext(ctx context.Context, text string, args []driver.NamedValue) (driver.Result, error) {
	return c.exec(ctx, text, args)
}
func (c fullConn) QueryContext(ctx context.Context, text string, args []driver.NamedValue) (driver.Rows, error) {
	return c.query(ctx, text, args)
}
func (c fullConn) CheckNamedValue(v *driver.NamedValue) error { return checkPoint(v) }
func (c fullConn) Ping(ctx context.Context) error             { c.db.got("ping", ctx); return c.db.note("ping") }
func (c fullConn) ResetSession(ctx context.Context) error {
	c.db.got("reset", ctx)
	return c.db.note("reset")
}
func (c fullConn) IsValid() bool { return c.db.fail == nil || c.db.fail("valid") == nil }

func (c oldConn) Exec(text string, args []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), c.run(context.Background(), "exec", text, plainArgs(args))
}
func (c oldConn) Query(text string, args []driver.Value) (driver.Rows, error) {
	return c.rows(text, plainArgs(args)), c.run(context.Background(), "query", text, plainArgs(args))
}
func (c execConn) ExecContext(ctx context.Context, text string, args []driver.NamedValue) (driver.Result, error) {
	return c.exec(ctx, text, args)
}
func (c queryConn) QueryContext(ctx context.Context, text string, args []driver.NamedValue) (driver.Rows, error) {
	return c.query(ctx, text, args)
}
func (c resetConn) ResetSession(context.Context) error         { return c.db.note("reset") }
func (c checkConn) CheckNamedValue(v *driver.NamedValue) error { return checkPoint(v) }

// usesOf are ways in which an application uses a pool. Each returns what came of it.
var usesOf = map[string]func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error){
	"Exec": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		_, err := db.ExecContext(ctx, q, args...)
		return "", err
	},
	"Query": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		return readRows(db.QueryContext(ctx, q, args...))
	},
	"QueryRow": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		var s string
		err := db.QueryRowContext(ctx, q, args...).Scan(&s)
		return "|" + s, err
	},
	"Prepare": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		s, err := db.PrepareContext(ctx, q)
		if err != nil {
			return "", err
		}
		defer func() { _ = s.Close() }()
		if _, err := s.ExecContext(ctx, args...); err != nil {
			return "", err
		}
		return readRows(s.QueryContext(ctx, args...))
	},
	"Tx": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return "", err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return "", err
		}
		s, err := tx.PrepareContext(ctx, q)
		if err != nil {
			return "", err
		}
		out, err := readRows(s.QueryContext(ctx, args...))
		return out, errors.Join(err, tx.Commit())
	},
	"Tx with options": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: true})
		if err != nil {
			return "", err
		}
		out, err := readRows(tx.QueryContext(ctx, q, args...))
		return out, errors.Join(err, tx.Rollback())
	},
	"Tx, read only": func(ctx context.Context, db *sql.DB, _ string, _ ...any) (string, error) {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return "", err
		}
		return "", tx.Commit()
	},
	"Conn": func(ctx context.Context, db *sql.DB, q string, args ...any) (string, error) {
		c, err := db.Conn(ctx)
		if err != nil {
			return "", err
		}
		defer func() { _ = c.Close() }()
		if _, err := c.ExecContext(ctx, q, args...); err != nil {
			return "", err
		}
		return readRows(c.QueryContext(ctx, q, args...))
	},
	"Ping": func(ctx context.Context, db *sql.DB, _ string, _ ...any) (string, error) {
		return "", db.PingContext(ctx)
	},
}

func readRows(rows *sql.Rows, err error) (string, error) {
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	types, err := rows.ColumnTypes()
	if err != nil {
		return "", err
	}
	out := types[0].DatabaseTypeName()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return "", err
		}
		out += "|" + s
	}
	return out, rows.Err()
}

const oldText, newText = "SELECT a FROM t WHERE id = ? AND owner = ?", "SELECT a FROM t WHERE id = ? AND ? IS NOT NULL"

// failing returns an error for one kind of event, once or always.
func failing(at string, err error, once bool) func(string) error {
	var mu sync.Mutex
	done := false
	return func(event string) error {
		mu.Lock()
		defer mu.Unlock()
		if event != at || done {
			return nil
		}
		done = once
		return err
	}
}

// A pool from ReplaceQueries asks the driver the same as the pool itself does if the application
// sends the new text: with every kind of driver, every way to use it, and every kind of error.
func TestReplaceQueriesLikeThePool(t *testing.T) {
	argsOf := map[string][]any{
		"plain": {1, "anna"}, "a type of the driver": {1, point{2, 3}}, "named": {sql.Named("id", 1), "anna"}, "an option": {1, "anna", "an option"}, "too few": {1},
	}
	events := []string{"", "connect", "reset", "valid", "ping", "begin", "commit", "rollback", "prepare", "exec", "query", "stmt exec", "stmt query"}
	n := 0
	for _, kind := range abilities {
		for way, f := range usesOf {
			for given, args := range argsOf {
				for _, at := range events {
					for name, err := range map[string]error{"bad": driver.ErrBadConn, "always bad": driver.ErrBadConn, "wrapped": fmt.Errorf("gone: %w", driver.ErrBadConn), "refused": errors.New("no such column")} {
						if at == "" && name != "bad" {
							continue
						}
						n++
						// Twice, so that a connection is used again.
						do := func(lent bool) (string, *fakeDB) {
							db := &fakeDB{kind: kind}
							pool, q := sql.OpenDB(db), newText
							defer func() { _ = pool.Close() }()
							use := pool
							spy := &spyT{}
							out := ""
							spy.during(func() {
								if lent {
									q, use = oldText, ReplaceQueries(spy, pool, nil, Query{Name: "q", Old: oldText, New: newText})
								}
								for i := range 3 {
									if i == 1 && at != "" {
										db.mu.Lock()
										db.fail = failing(at, err, name != "always bad")
										db.mu.Unlock()
									}
									s, err := f(t.Context(), use, q, args...)
									out += fmt.Sprintln(s, err)
								}
							})
							if pool.Stats().InUse != 0 {
								t.Errorf("%d connections did not come back", pool.Stats().InUse)
							}
							return out, db
						}
						want, plain := do(false)
						got, db := do(true)
						about := fmt.Sprintf("%s, %s, %s, %s %s", kind, way, given, name, at)
						if got != want {
							t.Errorf("%s: got\n%swant\n%s", about, got, want)
						}
						if way == "Prepare" { // its connection goes back in between, so the pool prepares it more often
							continue
						}
						if !slices.Equal(db.sent(), plain.sent()) {
							t.Errorf("%s: the driver was asked\n%q, want\n%q", about, db.sent(), plain.sent())
						}
						if o1, c1 := db.open(); true {
							if o2, c2 := plain.open(); o1 != o2 || c1 != c2 {
								t.Errorf("%s: %d opened and %d closed, want %d and %d", about, o1, c1, o2, c2)
							}
						}
					}
				}
				if t.Failed() {
					return
				}
			}
		}
	}
	t.Logf("%d cases", n)
}

// lent returns a pool from ReplaceQueries on db, and the original.
func lent(t testing.TB, db *fakeDB, tr *Trace, queries ...Query) (own, pool *sql.DB) {
	t.Helper()
	pool = sql.OpenDB(db)
	t.Cleanup(func() { _ = pool.Close() })
	if queries == nil {
		queries = []Query{{Name: "q", Old: oldText, New: newText}}
	}
	return ReplaceQueries(t, pool, tr, queries...), pool
}

// Only the whole text is replaced, once, and everything else is sent as it is.
func TestReplaceQueriesText(t *testing.T) {
	for _, kind := range abilities {
		own, _ := lent(t, &fakeDB{kind: kind}, nil, Query{Name: "a", Old: "A ?", New: "B ?"}, Query{Name: "b", Old: "B ?", New: "C ?"}, Query{Name: "b", Old: "D ?", New: "C ?"})
		for sent, want := range map[string]string{"A ?": "B ?", "B ?": "C ?", "D ?": "C ?", "A  ?": "A  ?", "A ?;": "A ?;", "a ?": "a ?", "C ?": "C ?"} {
			for way, f := range usesOf {
				got, err := f(t.Context(), own, sent, "x")
				if len(got) > 1 && !strings.Contains(got, "|"+want+"[x") {
					t.Errorf("%s, %s: %q gave %q, %v", kind, way, sent, got, err)
				}
			}
		}
	}
}

// What ran says that it did only if the database really got the new text.
func TestReplaceQueriesTrace(t *testing.T) {
	refused := errors.New("no such column")
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	do := func(way string, args ...any) func(context.Context, *sql.DB) {
		return func(ctx context.Context, db *sql.DB) { _, _ = usesOf[way](ctx, db, oldText, args...) }
	}
	for _, kind := range abilities {
		for name, tt := range map[string]struct {
			fail func(string) error
			ctx  context.Context
			f    func(context.Context, *sql.DB)
			want bool
		}{
			"Exec":              {nil, t.Context(), do("Exec", 1, "a"), true},
			"Query":             {nil, t.Context(), do("Query", 1, "a"), true},
			"QueryRow":          {nil, t.Context(), do("QueryRow", 1, "a"), true},
			"Prepare":           {nil, t.Context(), do("Prepare", 1, "a"), true},
			"Tx":                {nil, t.Context(), do("Tx", 1, "a"), true},
			"Conn":              {nil, t.Context(), do("Conn", 1, "a"), true},
			"refused":           {func(e string) error { return map[string]error{"exec": refused, "stmt exec": refused}[e] }, t.Context(), do("Exec", 1, "a"), true},
			"too few arguments": {nil, t.Context(), do("Prepare", 1), false},
			"another query":     {nil, t.Context(), func(ctx context.Context, db *sql.DB) { _, _ = db.ExecContext(ctx, "SELECT 1") }, false},
			"bad": {func(e string) error {
				return map[string]error{"exec": driver.ErrBadConn, "stmt exec": driver.ErrBadConn}[e]
			}, t.Context(), do("Exec", 1, "a"), false},
			"not prepared":         {func(e string) error { return map[string]error{"prepare": refused}[e] }, t.Context(), do("Prepare", 1, "a"), false},
			"the context is over":  {nil, ended, do("Exec", 1, "a"), false},
			"over in a statement":  {nil, t.Context(), statementAfter(cancelled), false},
			"over in a connection": {nil, t.Context(), connAfter(cancelled), false},
			"only prepared": {nil, t.Context(), func(ctx context.Context, db *sql.DB) {
				if s, err := db.PrepareContext(ctx, oldText); err == nil {
					_ = s.Close()
				}
			}, false},
		} {
			tr := new(Trace)
			own, _ := lent(t, &fakeDB{kind: kind, fail: tt.fail}, tr)
			ran := ranIn(tr, func() { tt.f(tt.ctx, own) })
			if got := slices.Contains(ran, "q"); got != tt.want || len(ran) > 1 {
				t.Errorf("%s, %s: ran %v, want %v", kind, name, ran, tt.want)
			}
		}
	}

	// A statement from the start of the program counts when it is used.
	tr := new(Trace)
	own, _ := lent(t, &fakeDB{kind: "full"}, tr)
	s, err := own.Prepare(oldText)
	if err != nil {
		t.Fatal(err)
	}
	if ran := ranIn(tr, func() { _, _ = s.Exec(1, "a") }); len(ran) != 1 {
		t.Errorf("ran %v", ran)
	}
}

func ranIn(tr *Trace, f func()) []string { return slices.Sorted(maps.Keys(tr.during(f))) }

func cancelled(ctx context.Context) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	return ctx
}

// These look at a driver that does not see the end of the context by itself.
func statementAfter(end func(context.Context) context.Context) func(context.Context, *sql.DB) {
	return func(ctx context.Context, db *sql.DB) {
		c, err := db.Conn(ctx)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if s, err := c.PrepareContext(ctx, oldText); err == nil {
			_, _ = s.ExecContext(end(ctx), 1, "a")
			if rows, err := s.QueryContext(end(ctx), 1, "a"); err == nil {
				_ = rows.Close()
			}
			_ = s.Close()
		}
	}
}

func connAfter(end func(context.Context) context.Context) func(context.Context, *sql.DB) {
	return func(ctx context.Context, db *sql.DB) {
		c, err := db.Conn(ctx)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.ExecContext(end(ctx), oldText, 1, "a")
		if rows, err := c.QueryContext(end(ctx), oldText, 1, "a"); err == nil {
			_ = rows.Close()
		}
	}
}

// One connection is enough for both pools, also with many users. It is always the same one, so a
// database in memory stays as it is, and in the end nothing is left over.
func TestReplaceQueriesShareConnections(t *testing.T) {
	for _, kind := range abilities {
		for _, most := range []int{1, 3} {
			before := runtime.NumGoroutine()
			db := &fakeDB{kind: kind, wait: func(context.Context, string) { runtime.Gosched() }}
			pool := sql.OpenDB(db)
			pool.SetMaxOpenConns(most)
			pool.SetMaxIdleConns(most)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			var own *sql.DB
			spy := &spyT{}
			_, logs := spy.during(func() {
				own = ReplaceQueries(spy, pool, new(Trace), Query{Name: "q", Old: oldText, New: newText})
				var all sync.WaitGroup
				for i := range 8 {
					for way, f := range usesOf {
						all.Go(func() {
							use := own
							want := "|" + newText + "[1 "
							if i%2 == 0 {
								use, want = pool, "|"+oldText+"[1 "
							}
							out, err := f(ctx, use, oldText, 1, i)
							if err != nil && !strings.Contains(err.Error(), "driver does not support") {
								t.Errorf("%s, %s: %v", kind, way, err)
							}
							if len(out) > 1 && !strings.Contains(out, want+fmt.Sprint(i)) && kind != "columns" {
								t.Errorf("%s, %s: got %q", kind, way, out)
							}
						})
					}
				}
				all.Wait()
				if n := own.Stats().Idle + own.Stats().InUse; n != 0 {
					t.Errorf("the new pool keeps %d", n)
				}
			})
			cancel()
			if len(logs) != 0 {
				t.Errorf("said %q", logs)
			}
			if opened, closed := db.open(); opened > most || closed != 0 {
				t.Errorf("%s: %d opened and %d closed", kind, opened, closed)
			}
			// The new pool is closed, and the original is not.
			if err := own.Ping(); err == nil {
				t.Error("the new pool is still open")
			}
			if out, err := usesOf["Query"](t.Context(), pool, oldText, 1, 2); err != nil || !strings.Contains(out, oldText) {
				t.Errorf("the original pool: %q, %v", out, err)
			}
			_ = pool.Close()
			if opened, closed := db.open(); opened != closed {
				t.Errorf("%s: %d opened and %d closed", kind, opened, closed)
			}
			for i := 0; runtime.NumGoroutine() > before; i++ {
				if i == 200 {
					t.Fatalf("%s: %d goroutines, and %d before", kind, runtime.NumGoroutine(), before)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}

// Whoever waits for a connection can give up, and a query that is running can be stopped.
func TestReplaceQueriesCancel(t *testing.T) {
	db := &fakeDB{kind: "full"}
	own, pool := lent(t, db, nil)
	pool.SetMaxOpenConns(1)
	held, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	if _, err := own.ExecContext(ctx, oldText, 1, 2); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	cancel()
	_ = held.Close()

	ctx, cancel = context.WithCancel(t.Context())
	db.wait = func(ctx context.Context, _ string) { cancel(); <-ctx.Done() }
	if _, err := own.ExecContext(ctx, oldText, 1, 2); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	db.wait = nil

	// A transaction whose context ends. The connection comes back clean, or not at all.
	for _, kind := range abilities {
		for _, pooled := range []bool{false, true} {
			db := &fakeDB{kind: kind}
			own, pool := lent(t, db, nil)
			pool.SetMaxOpenConns(1)
			if pooled {
				own = pool
			}
			ctx, cancel := context.WithCancel(t.Context())
			tx, err := own.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(oldText, 1, 2); err != nil {
				t.Fatal(err)
			}
			cancel()
			if err := pool.Ping(); err != nil {
				t.Errorf("%s: %v", kind, err)
			}
			if !slices.Contains(db.sent(), "rollback") {
				t.Errorf("%s: no rollback in %q", kind, db.sent())
			}
			if opened, _ := db.open(); (opened == 1) != (kind == "full" || kind == "skips") {
				t.Errorf("%s, original %v: %d opened", kind, pooled, opened)
			}
		}
	}
}

// brokenRows end with an error that only database/sql sees.
type brokenRows struct{ fakeRows }

func (*brokenRows) Close() error { return driver.ErrBadConn }

// A connection that breaks while rows are read must not go back.
func TestReplaceQueriesRowsBreak(t *testing.T) {
	db := &fakeDB{kind: "breaks"}
	own, pool := lent(t, db, nil)
	if rows, err := own.Query(oldText, 1, 2); err != nil || !errors.Is(rows.Close(), driver.ErrBadConn) {
		t.Fatalf("got %v", err)
	}
	if _, closed := db.open(); closed != 1 || pool.Stats().OpenConnections != 0 {
		t.Errorf("%d closed, and the pool has %d", closed, pool.Stats().OpenConnections)
	}
}

// The new pool can keep connections if somebody insists.
func TestReplaceQueriesWithIdle(t *testing.T) {
	db := &fakeDB{kind: "full"}
	own, _ := lent(t, db, nil)
	own.SetMaxIdleConns(1)
	for range 2 {
		if _, err := own.Exec(oldText, 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(strings.Join(db.sent(), " "), "reset"); n != 1 {
		t.Errorf("%d resets in %q", n, db.sent())
	}
	// It does not use a connection that the driver gives up, and pool does not get it back.
	for _, at := range []string{"valid", "reset"} {
		db := &fakeDB{kind: "full", fail: failing(at, driver.ErrBadConn, true)}
		own, _ := lent(t, db, nil)
		own.SetMaxIdleConns(1)
		for range 2 {
			if _, err := own.Exec(oldText, 1, 2); err != nil {
				t.Fatal(err)
			}
		}
		if opened, closed := db.open(); opened != 2 || closed != 1 {
			t.Errorf("%s: %d opened and %d closed", at, opened, closed)
		}
	}
}

func TestReplaceQueriesDriver(t *testing.T) {
	own, pool := lent(t, &fakeDB{}, nil)
	if own.Driver() != pool.Driver() {
		t.Errorf("the driver is %T", own.Driver())
	}
	// The original pool is closed too early, or cannot connect.
	_ = pool.Close()
	if err := own.Ping(); err == nil || err.Error() != "sql: database is closed" {
		t.Errorf("got %v", err)
	}
	own, _ = lent(t, &fakeDB{fail: failing("connect", errors.New("no way"), false)}, nil)
	if err := own.Ping(); err == nil || err.Error() != "no way" {
		t.Errorf("got %v", err)
	}
}

// The context ends while a driver that knows no context prepares a statement or begins a transaction.
func TestReplaceQueriesOldDriverIsLate(t *testing.T) {
	for _, event := range []string{"prepare", "begin"} {
		var logs [2][]string
		for i := range logs {
			ctx, cancel := context.WithCancel(t.Context())
			db := &fakeDB{kind: "poor", fail: func(e string) error {
				if e == event {
					cancel()
				}
				return nil
			}}
			own, pool := lent(t, db, nil, Query{Name: "q", Old: "A", New: "B"})
			q := "A"
			if i == 1 {
				own, q = pool, "B"
			}
			var err error
			if event == "begin" {
				_, err = own.BeginTx(ctx, nil)
			} else {
				_, err = own.PrepareContext(ctx, q)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: got %v", event, err)
			}
			logs[i] = db.sent()
		}
		if want := map[string]string{"prepare": "close statement", "begin": "rollback"}[event]; !slices.Equal(logs[0], logs[1]) || !slices.Contains(logs[0], want) {
			t.Errorf("%s: the driver was asked %q, want %q", event, logs[0], logs[1])
		}
	}
}

// The driver gets the context of the application in every call that takes one. Without it, a deadline
// or a value for tracing would be lost.
func TestReplaceQueriesContext(t *testing.T) {
	seen := map[string]bool{}
	for _, kind := range []string{"full", "skips"} {
		for way, f := range usesOf {
			db := &fakeDB{kind: kind, saw: func(event string, ctx context.Context) {
				seen[event] = true
				if ctx.Value(key{}) != "of the application" {
					t.Errorf("%s, %s: %s got another context", kind, way, event)
				}
			}}
			own, _ := lent(t, db, nil)
			own.SetMaxIdleConns(1) // so that it also asks for a reset
			for range 2 {
				if _, err := f(context.WithValue(t.Context(), key{}, "of the application"), own, oldText, 1, "a"); err != nil {
					t.Errorf("%s, %s: %v", kind, way, err)
				}
			}
		}
	}
	for _, event := range []string{"connect", "prepare", "begin", "exec", "query", "stmt exec", "stmt query", "ping", "reset"} {
		if !seen[event] {
			t.Errorf("%s was never called", event)
		}
	}
}

const secretText = "SELECT hidden_column FROM hidden_table WHERE id = ?"

func TestReplaceQueriesMisused(t *testing.T) {
	pool := sql.OpenDB(&fakeDB{})
	defer func() { _ = pool.Close() }()
	good := Query{"GetDoc", secretText, "SELECT 1"}
	for want, f := range map[string]func(testing.TB){
		"gohardenx: ReplaceQueries needs a pool":             func(t testing.TB) { ReplaceQueries(t, nil, nil, good) },
		"gohardenx: ReplaceQueries needs at least one Query": func(t testing.TB) { ReplaceQueries(t, pool, nil) },
		"gohardenx: ReplaceQueries: query 2 has no Name":     func(t testing.TB) { ReplaceQueries(t, pool, nil, good, Query{" ", secretText + " ", "SELECT 1"}) },
		`gohardenx: ReplaceQueries: the query "GetDoc" has no Old`: func(t testing.TB) {
			ReplaceQueries(t, pool, nil, Query{"GetDoc", "\n", "SELECT 1"})
		},
		`gohardenx: ReplaceQueries: the query "GetDoc" has no New`: func(t testing.TB) {
			ReplaceQueries(t, pool, nil, Query{"GetDoc", secretText, " "})
		},
		`gohardenx: ReplaceQueries: the query "GetDoc" has the same text in Old and New, so nothing would change`: func(t testing.TB) {
			ReplaceQueries(t, pool, nil, Query{"GetDoc", secretText, secretText})
		},
		`gohardenx: ReplaceQueries: the query "Other" has the same Old as "GetDoc"`: func(t testing.TB) {
			ReplaceQueries(t, pool, nil, good, Query{"Other", secretText, "SELECT 2"})
		},
	} {
		after := false
		spy := &spyT{}
		if fatal, _ := spy.during(func() { f(spy); after = true }); fatal != want || after {
			t.Errorf("ended with %q, want %q", fatal, want)
		}
	}
	if n := pool.Stats().OpenConnections; n != 0 {
		t.Errorf("%d connections for nothing", n)
	}
}

// If a query is not replaced, a good defence looks unproven or unguarded. The test says why, and
// shows no query, no argument and nothing that the database said.
func TestReplaceQueriesHints(t *testing.T) {
	refuse := func(events ...string) func(string) error {
		return func(e string) error {
			if slices.Contains(events, e) {
				return errors.New("near hidden_column: syntax error")
			}
			return nil
		}
	}
	const never = `gohardenx: ReplaceQueries: the database never accepted New of "GetDoc". Is it valid, and does it have the placeholders of Old?`
	const spaces = `gohardenx: ReplaceQueries: the application sent a query that differs from Old of "GetDoc" only in white space, so it was not replaced. Old must be the same text`
	const around = `gohardenx: ReplaceQueries: the application sent a query like Old of "GetDoc" with more or less text around it, such as a comment, so it was not replaced. Old must be the whole text`
	const none = `gohardenx: ReplaceQueries: the application executed none of the queries, such as "GetDoc", so nothing was replaced. Is Old the whole text that it sends?`
	for name, tt := range map[string]struct {
		fail func(string) error
		sent []string
		want []string
	}{
		"nothing sent":        {nil, nil, []string{none}},
		"replaced":            {nil, []string{secretText}, nil},
		"replaced once":       {failing("stmt query", errors.New("deadlock"), true), []string{secretText, secretText}, nil},
		"replaced and spaces": {nil, []string{secretText, secretText + "\n"}, nil},
		"refused":             {refuse("stmt query"), []string{secretText}, []string{never}},
		"refused at first":    {refuse("prepare"), []string{secretText}, []string{never}},
		"stopped":             {failing("stmt query", fmt.Errorf("x: %w", context.Canceled), false), []string{secretText}, nil},
		"too late":            {failing("prepare", fmt.Errorf("x: %w", context.DeadlineExceeded), false), []string{secretText}, []string{none}},
		"the connection":      {failing("stmt query", driver.ErrBadConn, false), []string{secretText}, []string{none}},
		"the connection too":  {failing("prepare", driver.ErrBadConn, false), []string{secretText}, []string{none}},
		"a line break":        {nil, []string{strings.Replace(secretText, " FROM", "\n\tFROM", 1)}, []string{spaces}},
		"a space at the end":  {nil, []string{secretText + " "}, []string{spaces}},
		"a comment before":    {nil, []string{"-- name: GetDoc :one\n" + secretText}, []string{around}},
		"a semicolon":         {nil, []string{secretText + ";"}, []string{around}},
		"a part":              {nil, []string{strings.TrimSuffix(secretText, " WHERE id = ?") + " WHERE id"}, []string{around}},
		"a short part":        {nil, []string{"SELECT hidden_column"}, []string{none}},
		"a much longer one":   {nil, []string{"SELECT * FROM (" + secretText + ") AS x WHERE a = b AND c = d AND e = f AND g = h AND i = j"}, []string{none}},
		"another":             {nil, []string{"SELECT hidden_column FROM hidden_table WHERE owner = ?"}, []string{none}},
		"a typing mistake":    {nil, []string{strings.Replace(secretText, "hidden_table", "hiden_table", 1)}, []string{none}},
		"only the other one":  {nil, []string{"UPDATE t SET a = ?", "SELECT 1"}, nil},
		"spaces and more":     {nil, []string{secretText + " ", secretText + ";"}, []string{spaces}},
	} {
		pool := sql.OpenDB(&fakeDB{fail: tt.fail})
		spy := &spyT{}
		fatal, logs := spy.during(func() {
			own := ReplaceQueries(spy, pool, nil, Query{"GetDoc", secretText, strings.Replace(secretText, "id = ?", "? IS NOT NULL", 1)}, Query{"Unused", "UPDATE t SET a = ?", "SELECT ?"})
			for _, q := range tt.sent {
				if rows, err := own.Query(q, slices.Repeat([]any{"hidden argument"}, strings.Count(q, "?"))...); err == nil {
					_ = rows.Close()
				}
			}
		})
		_ = pool.Close()
		if fatal != "" || !slices.Equal(logs, tt.want) {
			t.Errorf("%s: ended with %q, said\n%q, want\n%q", name, fatal, logs, tt.want)
		}
		if strings.Contains(fmt.Sprint(logs), "hidden") {
			t.Errorf("%s: a secret in %q", name, logs)
		}
	}
}

func init() {
	const allowed = "SELECT owner FROM docs WHERE reader = ? AND owner = ?"
	unchecked := strings.Replace(allowed, "reader = ?", "? IS NOT NULL", 1)
	// The application asks the database who may read a document. sends is the text that it uses.
	proof := func(sends string, q Query, runs ...string) func(*testing.T) {
		return func(t *testing.T) {
			ProveRoutes(t, func(t *testing.T, off string) Spec {
				db := &fakeDB{kind: "full", table: func(text string, args []string) []string {
					if strings.Contains(text, "nobody") || strings.Contains(text, "reader = ?") && args[0] != args[1] {
						return nil
					}
					return []string{args[1]}
				}}
				db.fail = func(string) error {
					if log := db.sent(); strings.Contains(log[len(log)-1], "SELEC ") {
						return errors.New("syntax error")
					}
					return nil
				}
				pool, tr := sql.OpenDB(db), new(Trace)
				t.Cleanup(func() { _ = pool.Close() })
				if off != "" {
					pool = ReplaceQueries(t, pool, tr, q)
				}
				a := newProofApp()
				a.mayRead = func(who, owner string) bool {
					var s string
					return pool.QueryRow(sends, who, owner).Scan(&s) == nil
				}
				return a.spec(tr)
			}, Proof{Defence: "defence", Routes: []string{readDoc}, Runs: runs},
				Proof{Unproven: "not what this test is about", Routes: []string{writeDoc, adminNow, "GET /me"}})
		}
	}
	add := func(name string, green bool, want, not []string, run func(*testing.T)) {
		c := proofCases["no proofs"] // for its type
		c.run, c.green, c.want, c.not = run, green, want, append(not, "SELECT", "syntax")
		proofCases[name] = c
	}
	const guarded, hint = "\nGUARDED  defence:", "gohardenx: ReplaceQueries: "
	add("ReplaceQueries", true, []string{guarded, "GHX-ACCESS-04"}, []string{"UNGUARDED", "UNPROVEN", hint}, proof(allowed, Query{"MayRead", allowed, unchecked}, "MayRead"))
	add("ReplaceQueries, other spaces", false, []string{`"MayRead" only in white space`}, []string{guarded}, proof(strings.Replace(allowed, " WHERE", "\n\tWHERE", 1), Query{"MayRead", allowed, unchecked}, "MayRead"))
	add("ReplaceQueries, still checks", false, []string{"UNGUARDED  defence"}, []string{guarded, hint}, proof(allowed, Query{"MayRead", allowed, allowed + " AND 1 = 1"}, "MayRead"))
	add("ReplaceQueries, no longer valid", false, []string{"UNPROVEN  defence", `never accepted New of "MayRead"`}, []string{guarded}, proof(allowed, Query{"MayRead", allowed, "SELEC " + unchecked}, "MayRead"))
	add("ReplaceQueries, finds nothing", false, []string{"UNPROVEN  defence"}, []string{guarded, hint}, proof(allowed, Query{"MayRead", allowed, unchecked + " AND owner = 'nobody'"}, "MayRead"))
	add("ReplaceQueries, a typing mistake", false, []string{"UNGUARDED  defence", `executed none of the queries, such as "MayRead"`}, []string{guarded},
		proof(allowed, Query{"MayRead", strings.Replace(allowed, "docs", "dosc", 1), unchecked}))
}
