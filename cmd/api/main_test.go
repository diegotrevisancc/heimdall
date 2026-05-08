package main

import (
	"errors"
	"testing"

	"heimdall/internal/config"
	"heimdall/internal/infrastructure/database/migrations"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestBuildEngineAndService(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if err := migrations.Run(db); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	cfg := config.Config{JWTSecret: "secret"}
	engine := buildEngine(cfg, db)
	if engine == nil {
		t.Fatal("expected engine")
	}

	service := newAuthService(db, "secret")
	if service == nil {
		t.Fatal("expected auth service")
	}
}

func TestRun(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	runner := &fakeEngineRunner{}
	err = run(config.Config{Port: "8080", JWTSecret: "secret"}, func(string) (*gorm.DB, error) {
		return db, nil
	}, func(*gorm.DB) error {
		return nil
	}, runner)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if runner.address != ":8080" {
		t.Fatalf("unexpected address: %s", runner.address)
	}
}

func TestRunErrors(t *testing.T) {
	cfg := config.Config{Port: "8080", JWTSecret: "secret"}

	if err := run(cfg, func(string) (*gorm.DB, error) {
		return nil, errors.New("db")
	}, func(*gorm.DB) error {
		return nil
	}, &fakeEngineRunner{}); err == nil {
		t.Fatal("expected database error")
	}

	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if err := run(cfg, func(string) (*gorm.DB, error) {
		return db, nil
	}, func(*gorm.DB) error {
		return errors.New("migrate")
	}, &fakeEngineRunner{}); err == nil {
		t.Fatal("expected migration error")
	}

	if err := run(cfg, func(string) (*gorm.DB, error) {
		return db, nil
	}, func(*gorm.DB) error {
		return nil
	}, &fakeEngineRunner{err: errors.New("run")}); err == nil {
		t.Fatal("expected runner error")
	}
}

func TestRunMainAndRunner(t *testing.T) {
	originalLoadConfig := loadConfig
	originalOpenDatabase := openDatabase
	originalRunMigrate := runMigrate
	originalRunGinEngine := runGinEngine
	defer func() {
		loadConfig = originalLoadConfig
		openDatabase = originalOpenDatabase
		runMigrate = originalRunMigrate
		runGinEngine = originalRunGinEngine
	}()

	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	loadConfig = func() config.Config {
		return config.Config{Port: "8080", JWTSecret: "secret"}
	}
	openDatabase = func(string) (*gorm.DB, error) {
		return db, nil
	}
	runMigrate = func(*gorm.DB) error {
		return nil
	}

	called := false
	runGinEngine = func(_ *gin.Engine, address string) error {
		called = address == ":8080"
		return nil
	}

	if err := runMain(); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if !called {
		t.Fatal("expected gin runner to be called")
	}

	runner := ginEngineRunner{}
	if err := runner.Run(gin.New(), ":8081"); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

type fakeEngineRunner struct {
	address string
	err     error
}

func (f *fakeEngineRunner) Run(_ *gin.Engine, address string) error {
	f.address = address
	return f.err
}
