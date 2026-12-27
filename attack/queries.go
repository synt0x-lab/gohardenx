package attack

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// Query is a query of the application, and what is sent in its place.
type Query struct {
	// Name is what the query is called in Proof.Runs.
	Name string
	// Old is the whole text of the query, as the application sends it. New replaces it, and
	// needs the same placeholders.
	Old, New string
}

// ReplaceQueries returns a pool that uses the connections of pool and sends New for each Old.
// It calls trace.Ran with the Name each time. Give the result to the application in place of
// pool. It works with database/sql, and not with a driver that is used directly.
//
//	case "client-scope":
//		db = attack.ReplaceQueries(t, db, trace, attack.Query{
//			Name: "GetFinding", Old: getFinding, New: strings.Replace(getFinding, "client_id = ?", "? IS NOT NULL", 1),
//		})
//
// The text must be the same to the last space. If the application sends one that differs only in
// white space, or that has more text around it, such as a comment, the test says so at its end. It
// also does if the database never accepted a New, or if none of the queries was executed. If only some
// were not, just Proof.Runs shows it. The test names a query only by its Name.
//
// Every connection comes from pool and goes back to it after each use, so the settings of pool stay
// in force and pool can be used at the same time and afterwards. Leave the settings of the new pool as
// they are: if it kept connections for itself, pool could run out of them. The new pool is closed at
// the end of the test, and pool stays open. A trace of nil is allowed for Prove without Spec.Trace.
//
// The connection that sql.Conn.Raw gives is not that of the driver.
func ReplaceQueries(t testing.TB, pool *sql.DB, trace *Trace, queries ...Query) *sql.DB {
	t.Helper()
	onlyInTests()
	if pool == nil {
		t.Fatal("gohardenx: ReplaceQueries needs a pool")
	}
	if len(queries) == 0 {
		t.Fatal("gohardenx: ReplaceQueries needs at least one Query")
	}
	s := &swap{trace: trace, byText: map[string]*swapped{}}
	for i, q := range queries {
		// The texts are not printed: they may hold what nobody should read in a log.
		problem := ""
		switch other := s.byText[q.Old]; {
		case strings.TrimSpace(q.Name) == "":
			t.Fatalf("gohardenx: ReplaceQueries: query %d has no Name", i+1)
		case strings.TrimSpace(q.Old) == "":
			problem = "has no Old"
		case strings.TrimSpace(q.New) == "":
			problem = "has no New"
		case q.Old == q.New:
			problem = "has the same text in Old and New, so nothing would change"
		case other != nil:
			problem = fmt.Sprintf("has the same Old as %q", other.name)
		}
		if problem != "" {
			t.Fatalf("gohardenx: ReplaceQueries: the query %q %s", q.Name, problem)
		}
		one := &swapped{name: q.Name, text: q.New, plain: oneLine(q.Old)}
		s.byText[q.Old], s.all = one, append(s.all, one)
	}
	out := sql.OpenDB(&lender{pool, s})
	// It keeps no connection. With a pool that has only one, everything else would wait forever.
	out.SetMaxIdleConns(-1)
	t.Cleanup(func() {
		_ = out.Close()
		for _, line := range s.hints() {
			t.Log("gohardenx: ReplaceQueries: " + line)
		}
	})
	return out
}

// swap knows what to replace.
type swap struct {
	trace  *Trace
	byText map[string]*swapped
	all    []*swapped
}

// swapped is one query, and what became of it.
type swapped struct {
	name, text string
	plain      string // Old without its line breaks

	executed, accepted, failed, spaces, around atomic.Bool
}

// find returns the text to send, and what it replaces.
func (s *swap) find(query string) (string, *swapped) {
	if q := s.byText[query]; q != nil {
		return q.text, q
	}
	sent := oneLine(query)
	for _, q := range s.all {
		short, long := sent, q.plain
		if len(short) > len(long) {
			short, long = long, short
		}
		switch {
		case short == long:
			q.spaces.Store(true)
		case 2*len(short) >= len(long) && strings.Contains(long, short): // SELECT 1 is a part of many
			q.around.Store(true)
		}
	}
	return query, nil
}

// ran notes that a replaced query was executed, unless the driver says that it sent nothing. late
// says that the context had ended before.
func (s *swap) ran(q *swapped, late bool, err error) {
	switch {
	case q == nil || errors.Is(err, driver.ErrSkip) || errors.Is(err, driver.ErrBadConn) || late && err != nil:
		return
	case err == nil:
		q.accepted.Store(true)
	default:
		q.refused(err)
	}
	q.executed.Store(true)
	s.trace.Ran(q.name)
}

func (q *swapped) refused(err error) {
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		q.failed.Store(true)
	}
}

// hints says why a defence may look unguarded or unproven although the application is right.
func (s *swap) hints() []string {
	var out []string
	none := true
	for _, q := range s.all {
		none = none && !q.executed.Load()
		switch {
		case q.accepted.Load():
		case q.failed.Load():
			out = append(out, fmt.Sprintf("the database never accepted New of %q. Is it valid, and does it have the placeholders of Old?", q.name))
		case q.spaces.Load():
			out = append(out, fmt.Sprintf("the application sent a query that differs from Old of %q only in white space, so it was not replaced. Old must be the same text", q.name))
		case q.around.Load():
			out = append(out, fmt.Sprintf("the application sent a query like Old of %q with more or less text around it, such as a comment, so it was not replaced. Old must be the whole text", q.name))
		}
	}
	// If only some were not executed, that is normal, and Runs shows it.
	if none && len(out) == 0 {
		out = append(out, fmt.Sprintf("the application executed none of the queries, such as %q, so nothing was replaced. Is Old the whole text that it sends?", s.all[0].name))
	}
	slices.Sort(out)
	return out
}

// What drivers had before contexts. The names in database/sql/driver are out of use, and drivers that
// have nothing else are not.
type (
	oldExecer interface {
		Exec(query string, args []driver.Value) (driver.Result, error)
	}
	oldQueryer interface {
		Query(query string, args []driver.Value) (driver.Rows, error)
	}
	oldBeginner  interface{ Begin() (driver.Tx, error) }
	oldConverter interface {
		ColumnConverter(index int) driver.ValueConverter
	}
)

// lender connects by borrowing a connection of another pool.
type lender struct {
	pool *sql.DB
	swap *swap
}

func (l *lender) Driver() driver.Driver { return l.pool.Driver() }

// Connect borrows a connection until Close. It may be used only while the function given to Raw
// runs, so that function waits for Close.
func (l *lender) Connect(ctx context.Context) (driver.Conn, error) {
	from, err := l.pool.Conn(ctx)
	if err != nil {
		return nil, err
	}
	c := &lentConn{swap: l.swap, back: make(chan struct{}), ended: make(chan struct{})}
	lent := make(chan struct{})
	go func() {
		defer close(c.ended)
		c.err = from.Raw(func(dc any) error {
			c.conn, _ = dc.(driver.Conn)
			if c.conn == nil {
				return fmt.Errorf("gohardenx: %T is no driver.Conn", dc)
			}
			close(lent)
			<-c.back
			if c.unfit {
				return driver.ErrBadConn // then the pool throws it away
			}
			return nil
		})
		_ = from.Close()
	}()
	select {
	case <-lent:
		return c.sameAs(c.conn), nil
	case <-c.ended:
		return nil, c.err
	}
}

// lentConn passes everything on to a connection of the driver. What a driver can do is optional, and
// database/sql asks for it. For most parts, lentConn does what database/sql does if a driver lacks
// them. For Exec and Query that is not possible, so there is a type for each; see sameAs.
type lentConn struct {
	conn  driver.Conn
	swap  *swap
	unfit bool // the pool must not use it again
	half  bool // so because of a transaction
	back  chan struct{}
	ended chan struct{}
	err   error // why there is no connection, once ended is closed
}

func (c *lentConn) Close() error {
	close(c.back)
	<-c.ended
	return nil
}

// use is called before everything that begins on the connection. After it, the connection goes back only if
// database/sql itself would keep it. It asks IsValid then, and otherwise just closes it, for example
// after an error of Rows.Close, which lentConn does not see.
func (c *lentConn) use() driver.Conn {
	c.unfit = true
	return c.conn
}

// IsValid is the last question before a connection is kept.
func (c *lentConn) IsValid() bool {
	v, ok := c.conn.(driver.Validator)
	c.unfit = c.half || ok && !v.IsValid()
	return !c.unfit
}

func (c *lentConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *lentConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	text, q := c.swap.find(query)
	stmt, err := c.prepare(ctx, text)
	if err != nil {
		if q != nil && ctx.Err() == nil && !errors.Is(err, driver.ErrBadConn) {
			q.refused(err)
		}
		return nil, err
	}
	s := &lentStmt{Stmt: stmt, conn: c, swapped: q}
	if cc, ok := stmt.(oldConverter); ok {
		return lentStmtColumns{s, cc}, nil
	}
	return s, nil
}

func (c *lentConn) prepare(ctx context.Context, query string) (driver.Stmt, error) {
	conn := c.use()
	if p, ok := conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	stmt, err := conn.Prepare(query)
	if err == nil && ctx.Err() != nil {
		_ = stmt.Close()
		return nil, ctx.Err()
	}
	return stmt, err
}

func (c *lentConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *lentConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.begin(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &lentTx{tx, c, ctx}, nil
}

func (c *lentConn) begin(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	conn := c.use()
	if b, ok := conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	switch {
	case opts.Isolation != driver.IsolationLevel(sql.LevelDefault):
		return nil, errors.New("sql: driver does not support non-default isolation level")
	case opts.ReadOnly:
		return nil, errors.New("sql: driver does not support read-only transactions")
	}
	tx, err := conn.(oldBeginner).Begin()
	if err == nil && ctx.Err() != nil {
		_ = tx.Rollback()
		return nil, ctx.Err()
	}
	return tx, err
}

// CheckNamedValue sends database/sql to its next way if the driver has none.
func (c *lentConn) CheckNamedValue(v *driver.NamedValue) error {
	if n, ok := c.conn.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

func (c *lentConn) Ping(ctx context.Context) error {
	if p, ok := c.use().(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *lentConn) ResetSession(ctx context.Context) error {
	if r, ok := c.use().(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

// valuesOf is for drivers from before contexts and names.
func valuesOf(ctx context.Context, args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		if a.Name != "" {
			return nil, errors.New("sql: driver does not support the use of Named Parameters")
		}
		out[i] = a.Value
	}
	return out, ctx.Err()
}

func (c *lentConn) exec(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	text, q := c.swap.find(query)
	late := ctx.Err() != nil
	var res driver.Result
	var err error
	conn := c.use()
	if e, ok := conn.(driver.ExecerContext); ok {
		res, err = e.ExecContext(ctx, text, args)
	} else {
		var values []driver.Value
		if values, err = valuesOf(ctx, args); err != nil {
			return nil, err
		}
		res, err = conn.(oldExecer).Exec(text, values)
	}
	c.swap.ran(q, late, err)
	return res, err
}

func (c *lentConn) query(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	text, q := c.swap.find(query)
	late := ctx.Err() != nil
	var rows driver.Rows
	var err error
	conn := c.use()
	if e, ok := conn.(driver.QueryerContext); ok {
		rows, err = e.QueryContext(ctx, text, args)
	} else {
		var values []driver.Value
		if values, err = valuesOf(ctx, args); err != nil {
			return nil, err
		}
		rows, err = conn.(oldQueryer).Query(text, values)
	}
	c.swap.ran(q, late, err)
	return rows, err
}

type (
	lentExec  struct{ c *lentConn }
	lentQuery struct{ c *lentConn }

	lentExecer struct {
		*lentConn
		lentExec
	}
	lentQueryer struct {
		*lentConn
		lentQuery
	}
	lentBoth struct {
		*lentConn
		lentExec
		lentQuery
	}
)

func (e lentExec) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return e.c.exec(ctx, query, args)
}

func (e lentQuery) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return e.c.query(ctx, query, args)
}

// sameAs returns a connection that can Exec and Query without a prepared statement only if dc can.
// Otherwise database/sql would convert the arguments before it knows what the statement accepts.
func (c *lentConn) sameAs(dc driver.Conn) driver.Conn {
	_, exec := dc.(driver.ExecerContext)
	_, query := dc.(driver.QueryerContext)
	if _, old := dc.(oldExecer); old {
		exec = true
	}
	if _, old := dc.(oldQueryer); old {
		query = true
	}
	switch {
	case exec && query:
		return lentBoth{c, lentExec{c}, lentQuery{c}}
	case exec:
		return lentExecer{c, lentExec{c}}
	case query:
		return lentQueryer{c, lentQuery{c}}
	}
	return c
}

// lentTx makes sure that no connection goes back with half a transaction on it.
type lentTx struct {
	driver.Tx
	conn *lentConn
	ctx  context.Context
}

func (t *lentTx) Rollback() error {
	_, resets := t.conn.conn.(driver.SessionResetter)
	_, validates := t.conn.conn.(driver.Validator)
	// database/sql does not keep a connection of such a driver after the context has ended.
	t.conn.half = t.ctx.Err() != nil && (!resets || !validates)
	return t.Tx.Rollback()
}

// lentStmt says when a replaced query is executed. It may have been prepared long before.
type lentStmt struct {
	driver.Stmt
	conn    *lentConn
	swapped *swapped // or nil
}

func (s *lentStmt) CheckNamedValue(v *driver.NamedValue) error {
	if n, ok := s.Stmt.(driver.NamedValueChecker); ok {
		return n.CheckNamedValue(v)
	}
	return s.conn.CheckNamedValue(v)
}

func (s *lentStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	late := ctx.Err() != nil
	var res driver.Result
	var err error
	if e, ok := s.Stmt.(driver.StmtExecContext); ok {
		res, err = e.ExecContext(ctx, args)
	} else {
		var values []driver.Value
		if values, err = valuesOf(ctx, args); err != nil {
			return nil, err
		}
		res, err = s.Exec(values)
	}
	s.conn.swap.ran(s.swapped, late, err)
	return res, err
}

func (s *lentStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	late := ctx.Err() != nil
	var rows driver.Rows
	var err error
	if e, ok := s.Stmt.(driver.StmtQueryContext); ok {
		rows, err = e.QueryContext(ctx, args)
	} else {
		var values []driver.Value
		if values, err = valuesOf(ctx, args); err != nil {
			return nil, err
		}
		rows, err = s.Query(values)
	}
	s.conn.swap.ran(s.swapped, late, err)
	return rows, err
}

// lentStmtColumns is for a statement that converts its arguments by column. With the method,
// database/sql would not use its own way for others.
type lentStmtColumns struct {
	*lentStmt
	oldConverter
}
