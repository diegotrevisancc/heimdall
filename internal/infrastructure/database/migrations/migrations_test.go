package migrations

import (
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestRun(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if err := Run(db); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}
