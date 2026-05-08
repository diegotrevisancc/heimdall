package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("DATABASE_HOST", "")
	t.Setenv("DATABASE_PORT", "")
	t.Setenv("DATABASE_USER", "")
	t.Setenv("DATABASE_PASSWORD", "")
	t.Setenv("DATABASE_NAME", "")
	t.Setenv("DATABASE_SSLMODE", "")
	t.Setenv("JWT_SECRET", "")

	cfg := Load()
	if cfg.Port != "8080" || cfg.DatabaseHost != "localhost" || cfg.JWTSecret != "change-me-in-production" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadOverridesAndDSN(t *testing.T) {
	t.Setenv("PORT", "9090")
	t.Setenv("DATABASE_HOST", "db")
	t.Setenv("DATABASE_PORT", "5433")
	t.Setenv("DATABASE_USER", "user")
	t.Setenv("DATABASE_PASSWORD", "password")
	t.Setenv("DATABASE_NAME", "dbname")
	t.Setenv("DATABASE_SSLMODE", "require")
	t.Setenv("JWT_SECRET", "secret")

	cfg := Load()
	if cfg.Port != "9090" || cfg.JWTSecret != "secret" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	expected := "host=db port=5433 user=user password=password dbname=dbname sslmode=require"
	if cfg.DatabaseDSN() != expected {
		t.Fatalf("unexpected dsn: %s", cfg.DatabaseDSN())
	}
}
