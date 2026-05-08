package security

import (
	"strings"
	"testing"
	"time"

	domain "heimdall/internal/domain/auth"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWTService(t *testing.T) {
	service := NewJWTService("secret")
	now := time.Now().UTC()

	tokens, err := service.Generate(domain.User{
		PublicID: "public-id",
		Name:     "Diego",
	}, "refresh-token", now)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	claims, err := service.ParseAccessToken(tokens.AccessToken)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if claims.PublicID != "public-id" || claims.RefreshToken != "refresh-token" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	refreshToken, err := service.GenerateRefreshToken()
	if err != nil || refreshToken == "" {
		t.Fatalf("expected refresh token, got %q and %v", refreshToken, err)
	}
}

func TestJWTServiceExpiredAndInvalid(t *testing.T) {
	service := NewJWTService("secret")
	now := time.Now().UTC()

	tokens, err := service.Generate(domain.User{
		PublicID: "public-id",
		Name:     "Diego",
	}, "refresh-token", now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if _, err := service.ParseAccessToken(tokens.AccessToken); err == nil {
		t.Fatal("expected parse error for expired token")
	}

	claims, err := service.ParseAccessTokenAllowExpired(tokens.AccessToken)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if claims.PublicID != "public-id" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	if err := service.ValidateRefreshToken(""); err == nil {
		t.Fatal("expected invalid refresh token")
	}
	if err := service.ValidateRefreshToken("token"); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if _, err := service.ParseAccessTokenAllowExpired("invalid"); err == nil {
		t.Fatal("expected invalid token error")
	}
}

func TestJWTServiceSigningAndRefreshFailures(t *testing.T) {
	service := NewJWTService("secret")
	invalidToken := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"public_id": "public-id"})
	signedToken, err := invalidToken.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if _, err := service.ParseAccessToken(signedToken); err == nil {
		t.Fatal("expected invalid signing method error")
	}
	if _, err := service.ParseAccessToken("invalid"); err == nil {
		t.Fatal("expected invalid token parse error")
	}

	originalSigner := signJWT
	signJWT = func(*jwt.Token, []byte) (string, error) {
		return "", domain.ErrInvalidToken
	}
	defer func() {
		signJWT = originalSigner
	}()

	if _, err := service.Generate(domain.User{PublicID: "public-id", Name: "Diego"}, "refresh-token", time.Now().UTC()); err == nil {
		t.Fatal("expected signing error")
	}

	originalReader := tokenRandomReader
	tokenRandomReader = strings.NewReader("")
	defer func() {
		tokenRandomReader = originalReader
	}()

	if _, err := service.GenerateRefreshToken(); err == nil {
		t.Fatal("expected refresh token generation error")
	}
}
