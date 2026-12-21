package db

import (
	"io/fs"
	"strings"
	"testing"

	"totp-login/migrations"
)

func TestSplitMigrations(t *testing.T) {
	b, err := fs.ReadFile(migrations.FS, "001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	stmts := splitSQL(string(b))
	if len(stmts) != 5 {
		t.Fatalf("want 5 statements, got %d", len(stmts))
	}
	for _, s := range stmts {
		if !strings.HasPrefix(s, "CREATE TABLE IF NOT EXISTS") {
			t.Fatalf("unexpected statement start: %.40q", s)
		}
	}
}
