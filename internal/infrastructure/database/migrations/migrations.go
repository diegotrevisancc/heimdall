package migrations

import (
	domain "heimdall/internal/domain/auth"

	"gorm.io/gorm"
)

func Run(db *gorm.DB) error {
	return db.AutoMigrate(&domain.User{}, &domain.Session{})
}
