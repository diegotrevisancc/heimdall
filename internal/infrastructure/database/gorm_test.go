package database

import (
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestOpenWithDialector(t *testing.T) {
	db, err := open(sqlite.Open("file::memory:?cache=shared"))
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if db == nil {
		t.Fatal("expected db")
	}
}

func TestOpen(t *testing.T) {
	originalDialector := postgresDialector
	postgresDialector = func(string) gorm.Dialector {
		return sqlite.Open("file::memory:?cache=shared")
	}
	defer func() {
		postgresDialector = originalDialector
	}()

	db, err := Open("ignored")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if db == nil {
		t.Fatal("expected db")
	}
}
