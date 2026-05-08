package router

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	domain "heimdall/internal/domain/auth"
	"heimdall/internal/infrastructure/http/handler"
	"heimdall/internal/infrastructure/http/middleware"
	usecase "heimdall/internal/usecase/auth"

	"github.com/gin-gonic/gin"
)

func TestNew(t *testing.T) {
	gin.SetMode(gin.TestMode)

	service := &routerFakeService{
		loginUser: domain.AuthenticatedUser{Name: "Diego", PublicID: "public-id"},
		loginTokens: domain.Tokens{
			AccessToken:  "access",
			RefreshToken: "refresh",
		},
		meOutput: usecase.MeOutput{Name: "Diego", PublicID: "public-id"},
	}
	authHandler := handler.NewAuthHandler(service)
	authGuard := middleware.NewAuthGuard(routerFakeValidator{
		user: domain.AuthenticatedUser{ID: 1, Name: "Diego", PublicID: "public-id"},
	}, routerFakeRefresher{})
	engine := New(authHandler, authGuard)

	testCases := []struct {
		method string
		path   string
		body   string
		auth   string
		status int
	}{
		{method: http.MethodPost, path: "/api/v1/register", body: `{"name":"Diego","email":"diego@example.com","password":"secret"}`, status: http.StatusCreated},
		{method: http.MethodPost, path: "/api/v1/login", body: `{"email":"diego@example.com","password":"secret"}`, status: http.StatusOK},
		{method: http.MethodGet, path: "/api/v1/me", auth: "Bearer token", status: http.StatusOK},
		{method: http.MethodPost, path: "/api/v1/logout", auth: "Bearer token", status: http.StatusNoContent},
	}

	for _, testCase := range testCases {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(testCase.method, testCase.path, bytes.NewBufferString(testCase.body))
		if testCase.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if testCase.auth != "" {
			request.Header.Set("Authorization", testCase.auth)
		}
		engine.ServeHTTP(recorder, request)
		if recorder.Code != testCase.status {
			t.Fatalf("unexpected status for %s %s: got %d want %d", testCase.method, testCase.path, recorder.Code, testCase.status)
		}
	}
}

type routerFakeService struct {
	loginUser   domain.AuthenticatedUser
	loginTokens domain.Tokens
	meOutput    usecase.MeOutput
}

func (f *routerFakeService) Register(context.Context, usecase.RegisterInput) error {
	return nil
}

func (f *routerFakeService) Login(context.Context, usecase.LoginInput) (domain.AuthenticatedUser, domain.Tokens, error) {
	return f.loginUser, f.loginTokens, nil
}

func (f *routerFakeService) Logout(context.Context, domain.AuthenticatedUser) error {
	return nil
}

func (f *routerFakeService) Me(context.Context, domain.AuthenticatedUser) usecase.MeOutput {
	return f.meOutput
}

type routerFakeValidator struct {
	user domain.AuthenticatedUser
}

func (f routerFakeValidator) AuthenticateSession(context.Context, string) (domain.AuthenticatedUser, error) {
	return f.user, nil
}

type routerFakeRefresher struct{}

func (routerFakeRefresher) RefreshSession(context.Context, string) (domain.AuthenticatedUser, *domain.Tokens, error) {
	return domain.AuthenticatedUser{}, nil, nil
}
