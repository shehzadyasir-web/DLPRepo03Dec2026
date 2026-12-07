package mgmt

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"

	_ "github.com/lib/pq"
	_ "github.com/mattn/go-sqlite3"
)

// DB wraps database/sql with dialect metadata for placeholder rewriting.
type DB struct {
	*sql.DB
	Dialect string
}

func (d *DB) Exec(ctx context.Context, sql string, args ...any) (sql.Result, error) {
	return d.ExecContext(ctx, rebind(sql, d.Dialect), args...)
}

func (d *DB) QueryRow(ctx context.Context, sql string, args ...any) *sql.Row {
	return d.QueryRowContext(ctx, rebind(sql, d.Dialect), args...)
}

func (d *DB) Query(ctx context.Context, sql string, args ...any) (*sql.Rows, error) {
	return d.QueryContext(ctx, rebind(sql, d.Dialect), args...)
}

func OpenDB() (*DB, error) {
	url := os.Getenv("DLP_DATABASE_URL")
	if url == "" {
		return nil, fmt.Errorf("DLP_DATABASE_URL not set")
	}
	switch {
	case strings.HasPrefix(url, "sqlite:"):
		path := strings.TrimPrefix(url, "sqlite:///")
		path = strings.TrimPrefix(path, "sqlite://")
		if strings.HasPrefix(path, "./") {
			path = strings.TrimPrefix(path, "./")
		}
		db, err := sql.Open("sqlite3", path+"?_foreign_keys=on")
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(4)
		return &DB{DB: db, Dialect: "sqlite"}, nil
	case strings.HasPrefix(url, "postgres"):
		// Match psycopg dev defaults: local Postgres often has no TLS; lib/pq otherwise errors.
		if !strings.Contains(url, "sslmode=") {
			if strings.Contains(url, "?") {
				url += "&sslmode=disable"
			} else {
				url += "?sslmode=disable"
			}
		}
		db, err := sql.Open("postgres", url)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(8)
		return &DB{DB: db, Dialect: "postgres"}, nil
	default:
		return nil, fmt.Errorf("unsupported DLP_DATABASE_URL scheme")
	}
}
