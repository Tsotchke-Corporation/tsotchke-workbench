package qveil

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// SQLDialect selects the atomic upsert syntax for SQLNullifierStore.
type SQLDialect string

const (
	SQLDialectPostgres SQLDialect = "postgres"
	SQLDialectSQLite   SQLDialect = "sqlite"
)

var hex64Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// SQLNullifierStore implements NullifierStore backed by a shared PostgreSQL or SQLite database.
// It stores ONLY opaque 64-hex-char SHA3-256 hashes (zero user identity, zero IP, zero payment info)
// and enforces atomic cross-replica double-spend prevention via PRIMARY KEY conflict resolution.
type SQLNullifierStore struct {
	db      *sql.DB
	table   string
	dialect SQLDialect
	timeout time.Duration
}

// NewSQLNullifierStore creates a multi-replica NullifierStore on an existing *sql.DB connection pool.
func NewSQLNullifierStore(db *sql.DB, table string, dialect SQLDialect) (*SQLNullifierStore, error) {
	if db == nil {
		return nil, errors.New("nil *sql.DB")
	}
	if table == "" {
		table = "qveil_nullifiers"
	}
	if !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`).MatchString(table) {
		return nil, fmt.Errorf("invalid SQL table identifier: %q", table)
	}
	if dialect == "" {
		dialect = SQLDialectPostgres
	}
	if dialect != SQLDialectPostgres && dialect != SQLDialectSQLite {
		return nil, fmt.Errorf("unsupported SQL dialect: %q", dialect)
	}
	return &SQLNullifierStore{
		db:      db,
		table:   table,
		dialect: dialect,
		timeout: 5 * time.Second,
	}, nil
}

// EnsureSchema creates the nullifier table if it does not already exist.
func (s *SQLNullifierStore) EnsureSchema(ctx context.Context) error {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), s.timeout)
		defer cancel()
	}
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		nullifier_hash CHAR(64) PRIMARY KEY,
		spent_at_unix BIGINT NOT NULL
	)`, s.table)
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

// MarkSpent atomically inserts the 64-hex SHA3-256 nullifier hash.
// Returns (true, nil) if this replica won the race and marked it spent;
// returns (false, nil) if ANY replica already spent this nullifier (double-spend blocked!).
func (s *SQLNullifierStore) MarkSpent(hexKey string) (bool, error) {
	if !hex64Pattern.MatchString(hexKey) {
		return false, errors.New("nullifier key must be a 64-char hex SHA3-256 digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	nowUnix := time.Now().UTC().Unix()
	var query string
	if s.dialect == SQLDialectPostgres {
		query = fmt.Sprintf(
			`INSERT INTO %s (nullifier_hash, spent_at_unix) VALUES ($1, $2) ON CONFLICT (nullifier_hash) DO NOTHING`,
			s.table,
		)
	} else {
		query = fmt.Sprintf(
			`INSERT OR IGNORE INTO %s (nullifier_hash, spent_at_unix) VALUES (?, ?)`,
			s.table,
		)
	}

	res, err := s.db.ExecContext(ctx, query, hexKey, nowUnix)
	if err != nil {
		return false, fmt.Errorf("sql nullifier insert: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sql nullifier rowsAffected: %w", err)
	}
	return affected == 1, nil
}
