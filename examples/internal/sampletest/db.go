package sampletest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"
)

// OpenDB returns a pool for a database that is only this function: it says for each query whether
// there is a row. A real application has a real database here.
func OpenDB(t *testing.T, found func(query string, args []driver.NamedValue) bool) *sql.DB {
	t.Helper()
	db := sql.OpenDB(database{found})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type database struct {
	found func(string, []driver.NamedValue) bool
}

func (d database) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d database) Driver() driver.Driver                        { return nil }
func (database) Close() error                                   { return nil }

func (database) Prepare(string) (driver.Stmt, error) { return nil, errors.ErrUnsupported }
func (database) Begin() (driver.Tx, error)           { return nil, errors.ErrUnsupported }

func (d database) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return &rows{d.found(query, args)}, nil
}

type rows struct{ left bool }

func (*rows) Columns() []string { return []string{"found"} }
func (*rows) Close() error      { return nil }

func (r *rows) Next(row []driver.Value) error {
	if !r.left {
		return io.EOF
	}
	row[0], r.left = true, false
	return nil
}
