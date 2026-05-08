package auth

import (
	"context"
	"time"
)

type PasswordHasher interface {
	Hash(password string) (string, error)
	Compare(hashedPassword, password string) bool
}

type TokenService interface {
	Generate(user User, refreshToken string, now time.Time) (Tokens, error)
	ParseAccessToken(token string) (SessionClaims, error)
	ParseAccessTokenAllowExpired(token string) (SessionClaims, error)
	ValidateRefreshToken(token string) error
	GenerateRefreshToken() (string, error)
}

type Clock interface {
	Now() time.Time
}

type AuthContextKey string

const UserContextKey AuthContextKey = "auth_user"

type SessionRefresher interface {
	RefreshSession(ctx context.Context, accessToken string) (AuthenticatedUser, *Tokens, error)
}

type SessionAuthenticator interface {
	AuthenticateSession(ctx context.Context, accessToken string) (AuthenticatedUser, error)
}
