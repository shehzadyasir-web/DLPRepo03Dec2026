package mgmt

import (
	"database/sql"
	"fmt"
	"os"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

func OpenDB() (*sql.DB, error) {
	url := os.Getenv("DLP_DATABASE_URL")
	if url == "" {
		return nil, fmt.Errorf("DLP_DATABASE_URL not set")
	}
	if strings.HasPrefix(url, "sqlite:") {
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
		return db, nil
	}
	return nil, fmt.Errorf("postgres dlpd reader not implemented yet; keep Flask for this database")
}