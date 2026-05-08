package security

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"time"

	domain "heimdall/internal/domain/auth"

	"github.com/golang-jwt/jwt/v5"
)

type JWTService struct {
	secret []byte
}

var tokenRandomReader io.Reader = rand.Reader
var signJWT = func(token *jwt.Token, secret []byte) (string, error) {
	return token.SignedString(secret)
}

type accessClaims struct {
	PublicID     string `json:"public_id"`
	Name         string `json:"name"`
	RefreshToken string `json:"refresh_token"`
	jwt.RegisteredClaims
}

func NewJWTService(secret string) *JWTService {
	return &JWTService{secret: []byte(secret)}
}

func (s *JWTService) Generate(user domain.User, refreshToken string, now time.Time) (domain.Tokens, error) {
	accessExpiresAt := now.Add(30 * time.Minute)
	refreshExpiresAt := now.Add(24 * time.Hour)

	claims := accessClaims{
		PublicID:     user.PublicID,
		Name:         user.Name,
		RefreshToken: refreshToken,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(accessExpiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   user.PublicID,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedToken, err := signJWT(token, s.secret)
	if err != nil {
		return domain.Tokens{}, err
	}

	return domain.Tokens{
		AccessToken:      signedToken,
		RefreshToken:     refreshToken,
		AccessExpiresAt:  accessExpiresAt,
		RefreshExpiresAt: refreshExpiresAt,
	}, nil
}

func (s *JWTService) ParseAccessToken(token string) (domain.SessionClaims, error) {
	claims := accessClaims{}
	_, err := jwt.ParseWithClaims(token, &claims, s.keyFunc)
	if err != nil {
		return domain.SessionClaims{}, err
	}

	return toDomainClaims(claims), nil
}

func (s *JWTService) ParseAccessTokenAllowExpired(token string) (domain.SessionClaims, error) {
	claims := accessClaims{}
	_, err := jwt.ParseWithClaims(token, &claims, s.keyFunc, jwt.WithoutClaimsValidation())
	if err != nil {
		return domain.SessionClaims{}, err
	}

	return toDomainClaims(claims), nil
}

func (s *JWTService) ValidateRefreshToken(token string) error {
	if token == "" {
		return domain.ErrInvalidToken
	}
	return nil
}

func (s *JWTService) GenerateRefreshToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := io.ReadFull(tokenRandomReader, bytes); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(bytes), nil
}

func (s *JWTService) keyFunc(token *jwt.Token) (any, error) {
	if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
		return nil, domain.ErrInvalidToken
	}

	return s.secret, nil
}

func toDomainClaims(claims accessClaims) domain.SessionClaims {
	expiresAt := time.Time{}
	if claims.ExpiresAt != nil {
		expiresAt = claims.ExpiresAt.Time
	}

	return domain.SessionClaims{
		PublicID:     claims.PublicID,
		Name:         claims.Name,
		RefreshToken: claims.RefreshToken,
		ExpiresAt:    expiresAt,
	}
}
