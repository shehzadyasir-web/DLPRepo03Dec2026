package mgmt

import (
	"context"
	"database/sql"
)

func (s *Server) query(ctx context.Context, sql string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, rebind(sql, s.dialect), args...)
}

func (s *Server) queryRow(ctx context.Context, sql string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, rebind(sql, s.dialect), args...)
}

func (s *Server) exec(ctx context.Context, sql string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, rebind(sql, s.dialect), args...)
}
