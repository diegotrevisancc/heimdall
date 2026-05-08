package auth

import (
	"context"
	"time"
)

type UserRepository interface {
	Create(ctx context.Context, user *User) error
	FindByEmail(ctx context.Context, email string) (*User, error)
	FindByPublicID(ctx context.Context, publicID string) (*User, error)
}

type SessionRepository interface {
	Create(ctx context.Context, session *Session) error
	FindBySessionToken(ctx context.Context, sessionToken string) (*Session, error)
	FindByRefreshToken(ctx context.Context, refreshToken string) (*Session, error)
	DeleteByUserID(ctx context.Context, userID uint) error
	UpdateTokens(ctx context.Context, sessionID uint, sessionToken string, sessionExpiresAt, refreshExpiresAt time.Time) error
}
