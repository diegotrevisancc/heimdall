package auth

import "time"

type User struct {
	ID                uint      `gorm:"primaryKey"`
	PublicID          string    `gorm:"type:uuid;uniqueIndex;not null"`
	Name              string    `gorm:"size:255;not null"`
	Email             string    `gorm:"size:255;uniqueIndex;not null"`
	Password          string    `gorm:"size:255;not null"`
	PasswordChangedAt time.Time `gorm:"not null"`
	CreatedAt         time.Time `gorm:"not null"`
	UpdatedAt         time.Time `gorm:"not null"`
	Deleted           bool      `gorm:"not null;default:false"`
}

type Session struct {
	ID                  uint      `gorm:"primaryKey"`
	UserID              uint      `gorm:"index;not null"`
	SessionToken        string    `gorm:"size:512;uniqueIndex;not null"`
	RefreshSessionToken string    `gorm:"size:512;uniqueIndex;not null"`
	SessionExpiresAt    time.Time `gorm:"not null"`
	RefreshExpiresAt    time.Time `gorm:"not null"`
	CreatedAt           time.Time `gorm:"not null"`
	UpdatedAt           time.Time `gorm:"not null"`
}

type SessionClaims struct {
	PublicID     string
	Name         string
	RefreshToken string
	ExpiresAt    time.Time
}

type Tokens struct {
	AccessToken      string    `json:"access_token"`
	RefreshToken     string    `json:"refresh_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type AuthenticatedUser struct {
	ID       uint
	PublicID string
	Name     string
	Email    string
}
