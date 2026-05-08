package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	domain "heimdall/internal/domain/auth"

	"github.com/gin-gonic/gin"
)

func TestAuthGuardMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("missing token", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		context, engine := gin.CreateTestContext(recorder)
		engine.Use(NewAuthGuard(fakeValidator{}, fakeRefresher{}).Middleware())
		engine.GET("/private", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		request := httptest.NewRequest(http.MethodGet, "/private", nil)
		context.Request = request
		engine.HandleContext(context)

		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", recorder.Code)
		}
	})

	t.Run("valid token", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		engine := gin.New()
		engine.Use(NewAuthGuard(fakeValidator{
			user: domain.AuthenticatedUser{PublicID: "public-id", Name: "Diego"},
		}, fakeRefresher{}).Middleware())
		engine.GET("/private", func(c *gin.Context) {
			value, _ := c.Get(string(domain.UserContextKey))
			user := value.(domain.AuthenticatedUser)
			c.JSON(http.StatusOK, gin.H{"public_id": user.PublicID})
		})

		request := httptest.NewRequest(http.MethodGet, "/private", nil)
		request.Header.Set("Authorization", "Bearer valid-token")
		engine.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", recorder.Code)
		}
	})

	t.Run("refresh token", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		engine := gin.New()
		engine.Use(NewAuthGuard(fakeValidator{
			err: errors.New("expired"),
		}, fakeRefresher{
			user:   domain.AuthenticatedUser{PublicID: "public-id"},
			tokens: &domain.Tokens{AccessToken: "new-access-token"},
		}).Middleware())
		engine.GET("/private", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		request := httptest.NewRequest(http.MethodGet, "/private", nil)
		request.Header.Set("Authorization", "Bearer expired-token")
		engine.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", recorder.Code)
		}
		if recorder.Header().Get("X-Refreshed-Token") != "new-access-token" {
			t.Fatalf("expected refreshed token header")
		}
	})

	t.Run("refresh failure", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		engine := gin.New()
		engine.Use(NewAuthGuard(fakeValidator{
			err: errors.New("expired"),
		}, fakeRefresher{
			err: errors.New("unauthorized"),
		}).Middleware())
		engine.GET("/private", func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		request := httptest.NewRequest(http.MethodGet, "/private", nil)
		request.Header.Set("Authorization", "Bearer expired-token")
		engine.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", recorder.Code)
		}
	})
}

func TestExtractBearerToken(t *testing.T) {
	if token := extractBearerToken("Bearer token"); token != "token" {
		t.Fatalf("unexpected token: %s", token)
	}
	if token := extractBearerToken("token"); token != "" {
		t.Fatalf("expected empty token, got %s", token)
	}
}

type fakeValidator struct {
	user domain.AuthenticatedUser
	err  error
}

func (f fakeValidator) AuthenticateSession(_ context.Context, _ string) (domain.AuthenticatedUser, error) {
	return f.user, f.err
}

type fakeRefresher struct {
	user   domain.AuthenticatedUser
	tokens *domain.Tokens
	err    error
}

func (f fakeRefresher) RefreshSession(_ context.Context, _ string) (domain.AuthenticatedUser, *domain.Tokens, error) {
	return f.user, f.tokens, f.err
}
