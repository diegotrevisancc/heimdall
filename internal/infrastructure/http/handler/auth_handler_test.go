package handler

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	domain "heimdall/internal/domain/auth"
	usecase "heimdall/internal/usecase/auth"

	"github.com/gin-gonic/gin"
)

func TestAuthHandlerRegister(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("created", func(t *testing.T) {
		service := &fakeAuthService{}
		handler := NewAuthHandler(service)
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(`{"name":"Diego","email":"diego@example.com","password":"secret"}`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Register(context)

		if recorder.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d", recorder.Code)
		}
	})

	t.Run("bad request", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(`{`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Register(context)

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", recorder.Code)
		}
	})

	t.Run("conflict", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{registerErr: domain.ErrEmailAlreadyRegistered})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(`{"name":"Diego","email":"diego@example.com","password":"secret"}`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Register(context)

		if recorder.Code != http.StatusConflict {
			t.Fatalf("expected 409, got %d", recorder.Code)
		}
	})

	t.Run("invalid payload", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{registerErr: domain.ErrInvalidCredentials})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(`{"name":"Diego","email":"bad","password":"secret"}`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Register(context)

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", recorder.Code)
		}
	})
}

func TestAuthHandlerLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("success", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{
			loginUser: domain.AuthenticatedUser{Name: "Diego", PublicID: "public-id"},
			loginTokens: domain.Tokens{
				AccessToken:  "access",
				RefreshToken: "refresh",
			},
		})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"diego@example.com","password":"secret"}`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Login(context)

		if recorder.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", recorder.Code)
		}
	})

	t.Run("unauthorized", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{loginErr: domain.ErrInvalidCredentials})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"diego@example.com","password":"secret"}`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Login(context)

		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", recorder.Code)
		}
	})

	t.Run("bad request", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{`))
		context.Request.Header.Set("Content-Type", "application/json")

		handler.Login(context)

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", recorder.Code)
		}
	})
}

func TestAuthHandlerLogoutAndMe(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("logout success", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/logout", nil)
		context.Set(string(domain.UserContextKey), domain.AuthenticatedUser{ID: 1})

		handler.Logout(context)

		if recorder.Code != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", recorder.Code)
		}
	})

	t.Run("logout unauthorized", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodPost, "/logout", nil)

		handler.Logout(context)

		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", recorder.Code)
		}
	})

	t.Run("me success", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{
			meOutput: usecase.MeOutput{Name: "Diego", PublicID: "public-id"},
		})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodGet, "/me", nil)
		context.Set(string(domain.UserContextKey), domain.AuthenticatedUser{ID: 1, Name: "Diego", PublicID: "public-id"})

		handler.Me(context)

		if recorder.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", recorder.Code)
		}
	})

	t.Run("me unauthorized", func(t *testing.T) {
		handler := NewAuthHandler(&fakeAuthService{})
		recorder := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(recorder)
		context.Request = httptest.NewRequest(http.MethodGet, "/me", nil)

		handler.Me(context)

		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", recorder.Code)
		}
	})
}

type fakeAuthService struct {
	registerErr error
	loginUser   domain.AuthenticatedUser
	loginTokens domain.Tokens
	loginErr    error
	logoutErr   error
	meOutput    usecase.MeOutput
}

func (f *fakeAuthService) Register(_ context.Context, _ usecase.RegisterInput) error {
	return f.registerErr
}

func (f *fakeAuthService) Login(_ context.Context, _ usecase.LoginInput) (domain.AuthenticatedUser, domain.Tokens, error) {
	return f.loginUser, f.loginTokens, f.loginErr
}

func (f *fakeAuthService) Logout(_ context.Context, _ domain.AuthenticatedUser) error {
	return f.logoutErr
}

func (f *fakeAuthService) Me(_ context.Context, _ domain.AuthenticatedUser) usecase.MeOutput {
	return f.meOutput
}

var _ AuthService = (*fakeAuthService)(nil)

func TestAuthenticatedUserFromContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Set(string(domain.UserContextKey), domain.AuthenticatedUser{PublicID: "public-id"})
	user, ok := authenticatedUserFromContext(context)
	if !ok || user.PublicID != "public-id" {
		t.Fatalf("unexpected user: %+v", user)
	}

	context, _ = gin.CreateTestContext(httptest.NewRecorder())
	context.Set(string(domain.UserContextKey), "invalid")
	if _, ok := authenticatedUserFromContext(context); ok {
		t.Fatal("expected false for invalid user context")
	}
}

func TestAuthHandlerInternalErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewAuthHandler(&fakeAuthService{
		registerErr: errors.New("boom"),
		loginErr:    errors.New("boom"),
		logoutErr:   errors.New("boom"),
	})

	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(`{"name":"Diego","email":"diego@example.com","password":"secret"}`))
	context.Request.Header.Set("Content-Type", "application/json")
	handler.Register(context)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recorder.Code)
	}

	recorder = httptest.NewRecorder()
	context, _ = gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"email":"diego@example.com","password":"secret"}`))
	context.Request.Header.Set("Content-Type", "application/json")
	handler.Login(context)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recorder.Code)
	}

	recorder = httptest.NewRecorder()
	context, _ = gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "/logout", nil)
	context.Set(string(domain.UserContextKey), domain.AuthenticatedUser{ID: 1})
	handler.Logout(context)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", recorder.Code)
	}
}
