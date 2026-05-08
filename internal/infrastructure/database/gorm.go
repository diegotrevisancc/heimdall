package database

import (
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

var postgresDialector = postgres.Open

func Open(dsn string) (*gorm.DB, error) {
	return open(postgresDialector(dsn))
}

func open(dialector gorm.Dialector) (*gorm.DB, error) {
	return gorm.Open(dialector, &gorm.Config{})
}
