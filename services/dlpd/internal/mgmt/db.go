package mgmt

import (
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