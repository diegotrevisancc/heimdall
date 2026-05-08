package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	domain "heimdall/internal/domain/auth"
)

func TestServiceRegister(t *testing.T) {
	now := time.Date(2026, 5, 3, 10, 0, 0, 0, time.UTC)
	users := &fakeUserRepository{}
	service := NewService(users, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})

	err := service.Register(context.Background(), RegisterInput{
		Name:     " Diego ",
		Email:    " DIEGO@example.com ",
		Password: " secret ",
	})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if users.created == nil {
		t.Fatal("expected user to be created")
	}
	if users.created.Name != "Diego" {
		t.Fatalf("unexpected name: %s", users.created.Name)
	}
	if users.created.Email != "diego@example.com" {
		t.Fatalf("unexpected email: %s", users.created.Email)
	}
	if users.created.Password != "hashed:secret" {
		t.Fatalf("unexpected password: %s", users.created.Password)
	}
	if !users.created.PasswordChangedAt.Equal(now) {
		t.Fatalf("unexpected password changed at: %v", users.created.PasswordChangedAt)
	}
}

func TestServiceRegisterErrors(t *testing.T) {
	service := NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})

	testCases := []RegisterInput{
		{Name: "", Email: "mail@example.com", Password: "secret"},
		{Name: "Diego", Email: "invalid", Password: "secret"},
		{Name: "Diego", Email: "mail@example.com", Password: ""},
	}

	for _, testCase := range testCases {
		if err := service.Register(context.Background(), testCase); !errors.Is(err, domain.ErrInvalidCredentials) {
			t.Fatalf("expected invalid credentials, got %v", err)
		}
	}

	users := &fakeUserRepository{
		findByEmailUser: &domain.User{},
	}
	service = NewService(users, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Register(context.Background(), RegisterInput{Name: "Diego", Email: "mail@example.com", Password: "secret"}); !errors.Is(err, domain.ErrEmailAlreadyRegistered) {
		t.Fatalf("expected duplicate email error, got %v", err)
	}

	service = NewService(&fakeUserRepository{findByEmailErr: errors.New("boom")}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Register(context.Background(), RegisterInput{Name: "Diego", Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected repository error")
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{hashErr: errors.New("boom")}, fakeTokenService{}, fakeClock{})
	if err := service.Register(context.Background(), RegisterInput{Name: "Diego", Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected hash error")
	}

	service = NewService(&fakeUserRepository{createErr: errors.New("boom")}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Register(context.Background(), RegisterInput{Name: "Diego", Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected create error")
	}
}

func TestServiceLogin(t *testing.T) {
	now := time.Date(2026, 5, 3, 10, 0, 0, 0, time.UTC)
	users := &fakeUserRepository{
		findByEmailUser: &domain.User{
			ID:       7,
			PublicID: "public-id",
			Name:     "Diego",
			Email:    "diego@example.com",
			Password: "hashed:secret",
		},
	}
	sessions := &fakeSessionRepository{}
	service := NewService(users, sessions, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})

	user, tokens, err := service.Login(context.Background(), LoginInput{
		Email:    "diego@example.com",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if user.ID != 7 || user.PublicID != "public-id" {
		t.Fatalf("unexpected user: %+v", user)
	}
	if tokens.AccessToken != "access-public-id" || tokens.RefreshToken != "refresh-token" {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}
	if sessions.created == nil || sessions.created.UserID != 7 {
		t.Fatal("expected session to be created")
	}
}

func TestServiceLoginInvalidCredentials(t *testing.T) {
	service := NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})

	_, _, err := service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}

	service = NewService(&fakeUserRepository{
		findByEmailUser: &domain.User{Password: "hashed:other"},
	}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})

	_, _, err = service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}

	service = NewService(&fakeUserRepository{findByEmailErr: errors.New("boom")}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, _, err = service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected repository error")
	}

	service = NewService(&fakeUserRepository{
		findByEmailUser: &domain.User{Password: "hashed:secret", PublicID: "public-id"},
	}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{refreshErr: errors.New("boom")}, fakeClock{})
	if _, _, err = service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected refresh token generation error")
	}

	service = NewService(&fakeUserRepository{
		findByEmailUser: &domain.User{Password: "hashed:secret", PublicID: "public-id"},
	}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{generateErr: errors.New("boom")}, fakeClock{})
	if _, _, err = service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected token generation error")
	}

	service = NewService(&fakeUserRepository{
		findByEmailUser: &domain.User{ID: 1, Password: "hashed:secret", PublicID: "public-id"},
	}, &fakeSessionRepository{createErr: errors.New("boom")}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, _, err = service.Login(context.Background(), LoginInput{Email: "mail@example.com", Password: "secret"}); err == nil {
		t.Fatal("expected session create error")
	}
}

func TestServiceLogoutAndMe(t *testing.T) {
	sessions := &fakeSessionRepository{}
	service := NewService(&fakeUserRepository{
		findByPublicIDUser: &domain.User{ID: 3, PublicID: "public-id"},
	}, sessions, fakeHasher{}, fakeTokenService{}, fakeClock{})

	err := service.Logout(context.Background(), domain.AuthenticatedUser{PublicID: "public-id"})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if sessions.deletedUserID != 3 {
		t.Fatalf("expected deleted user id 3, got %d", sessions.deletedUserID)
	}

	err = service.Logout(context.Background(), domain.AuthenticatedUser{ID: 8})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	me := service.Me(context.Background(), domain.AuthenticatedUser{Name: "Diego", PublicID: "public-id"})
	if me.Name != "Diego" || me.PublicID != "public-id" {
		t.Fatalf("unexpected me output: %+v", me)
	}
}

func TestServiceLogoutErrors(t *testing.T) {
	service := NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Logout(context.Background(), domain.AuthenticatedUser{PublicID: "missing"}); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{findByPublicIDErr: errors.New("boom")}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Logout(context.Background(), domain.AuthenticatedUser{PublicID: "public-id"}); err == nil {
		t.Fatal("expected user repository error")
	}

	service = NewService(&fakeUserRepository{findByPublicIDUser: &domain.User{ID: 1}}, &fakeSessionRepository{deleteErr: errors.New("boom")}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if err := service.Logout(context.Background(), domain.AuthenticatedUser{PublicID: "public-id"}); err == nil {
		t.Fatal("expected session delete error")
	}
}

func TestServiceRefreshSession(t *testing.T) {
	now := time.Date(2026, 5, 3, 10, 0, 0, 0, time.UTC)
	users := &fakeUserRepository{
		findByPublicIDUser: &domain.User{ID: 7, PublicID: "public-id", Name: "Diego", Email: "diego@example.com"},
	}
	sessions := &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  9,
			UserID:              7,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
	}
	service := NewService(users, sessions, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})

	user, tokens, err := service.RefreshSession(context.Background(), "expired-token")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if user.ID != 7 || user.Name != "Diego" {
		t.Fatalf("unexpected user: %+v", user)
	}
	if tokens == nil || tokens.AccessToken != "access-public-id" {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}
	if sessions.updatedSessionID != 9 {
		t.Fatalf("expected session update, got %d", sessions.updatedSessionID)
	}
}

func TestServiceRefreshSessionErrors(t *testing.T) {
	now := time.Date(2026, 5, 3, 10, 0, 0, 0, time.UTC)
	service := NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{
		parseExpiredErr: errors.New("boom"),
	}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(-time.Minute),
		},
	}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findByRefreshErr: errors.New("boom"),
	}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); err == nil {
		t.Fatal("expected repository error")
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
	}, fakeHasher{}, fakeTokenService{validateRefreshErr: errors.New("boom")}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{findByPublicIDErr: errors.New("boom")}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
	}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); err == nil {
		t.Fatal("expected user lookup error")
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
	}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{findByPublicIDUser: &domain.User{PublicID: "public-id"}}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
		updateErr: errors.New("boom"),
	}, fakeHasher{}, fakeTokenService{}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); err == nil {
		t.Fatal("expected update tokens error")
	}

	service = NewService(&fakeUserRepository{findByPublicIDUser: &domain.User{PublicID: "public-id"}}, &fakeSessionRepository{
		findByRefreshTokenSession: &domain.Session{
			ID:                  1,
			RefreshSessionToken: "refresh-token",
			RefreshExpiresAt:    now.Add(time.Hour),
		},
	}, fakeHasher{}, fakeTokenService{generateErr: errors.New("boom")}, fakeClock{now: now})
	if _, _, err := service.RefreshSession(context.Background(), "token"); err == nil {
		t.Fatal("expected token generation error")
	}
}

func TestServiceAuthenticateSession(t *testing.T) {
	users := &fakeUserRepository{
		findByPublicIDUser: &domain.User{ID: 7, PublicID: "public-id", Name: "Diego", Email: "diego@example.com"},
	}
	sessions := &fakeSessionRepository{
		findBySessionTokenSession: &domain.Session{ID: 1, UserID: 7},
	}
	service := NewService(users, sessions, fakeHasher{}, fakeTokenService{}, fakeClock{})

	user, err := service.AuthenticateSession(context.Background(), "token")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if user.ID != 7 || user.Email != "diego@example.com" {
		t.Fatalf("unexpected user: %+v", user)
	}
}

func TestServiceAuthenticateSessionErrors(t *testing.T) {
	service := NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{
		parseErr: errors.New("boom"),
	}, fakeClock{})
	if _, err := service.AuthenticateSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, err := service.AuthenticateSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findBySessionErr: errors.New("boom"),
	}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, err := service.AuthenticateSession(context.Background(), "token"); err == nil {
		t.Fatal("expected session repository error")
	}

	service = NewService(&fakeUserRepository{findByPublicIDErr: errors.New("boom")}, &fakeSessionRepository{
		findBySessionTokenSession: &domain.Session{ID: 1},
	}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, err := service.AuthenticateSession(context.Background(), "token"); err == nil {
		t.Fatal("expected user repository error")
	}

	service = NewService(&fakeUserRepository{}, &fakeSessionRepository{
		findBySessionTokenSession: &domain.Session{ID: 1},
	}, fakeHasher{}, fakeTokenService{}, fakeClock{})
	if _, err := service.AuthenticateSession(context.Background(), "token"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected unauthorized, got %v", err)
	}
}

func TestSystemClockNow(t *testing.T) {
	if (SystemClock{}).Now().IsZero() {
		t.Fatal("expected non-zero time")
	}
}

type fakeUserRepository struct {
	created            *domain.User
	findByEmailUser    *domain.User
	findByPublicIDUser *domain.User
	createErr          error
	findByEmailErr     error
	findByPublicIDErr  error
}

func (f *fakeUserRepository) Create(_ context.Context, user *domain.User) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.created = user
	user.ID = 1
	return nil
}

func (f *fakeUserRepository) FindByEmail(_ context.Context, _ string) (*domain.User, error) {
	return f.findByEmailUser, f.findByEmailErr
}

func (f *fakeUserRepository) FindByPublicID(_ context.Context, _ string) (*domain.User, error) {
	return f.findByPublicIDUser, f.findByPublicIDErr
}

type fakeSessionRepository struct {
	created                   *domain.Session
	findBySessionTokenSession *domain.Session
	findByRefreshTokenSession *domain.Session
	deletedUserID             uint
	updatedSessionID          uint
	createErr                 error
	findBySessionErr          error
	findByRefreshErr          error
	deleteErr                 error
	updateErr                 error
}

func (f *fakeSessionRepository) Create(_ context.Context, session *domain.Session) error {
	if f.createErr != nil {
		return f.createErr
	}
	f.created = session
	return nil
}

func (f *fakeSessionRepository) FindBySessionToken(_ context.Context, _ string) (*domain.Session, error) {
	return f.findBySessionTokenSession, f.findBySessionErr
}

func (f *fakeSessionRepository) FindByRefreshToken(_ context.Context, _ string) (*domain.Session, error) {
	return f.findByRefreshTokenSession, f.findByRefreshErr
}

func (f *fakeSessionRepository) DeleteByUserID(_ context.Context, userID uint) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deletedUserID = userID
	return nil
}

func (f *fakeSessionRepository) UpdateTokens(_ context.Context, sessionID uint, _ string, _, _ time.Time) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.updatedSessionID = sessionID
	return nil
}

type fakeHasher struct {
	hashErr error
}

func (f fakeHasher) Hash(password string) (string, error) {
	if f.hashErr != nil {
		return "", f.hashErr
	}
	return "hashed:" + password, nil
}

func (fakeHasher) Compare(hashedPassword, password string) bool {
	return hashedPassword == "hashed:"+password
}

type fakeTokenService struct {
	parseErr           error
	parseExpiredErr    error
	generateErr        error
	refreshErr         error
	validateRefreshErr error
}

func (f fakeTokenService) Generate(user domain.User, refreshToken string, now time.Time) (domain.Tokens, error) {
	if f.generateErr != nil {
		return domain.Tokens{}, f.generateErr
	}
	return domain.Tokens{
		AccessToken:      "access-" + user.PublicID,
		RefreshToken:     refreshToken,
		AccessExpiresAt:  now.Add(30 * time.Minute),
		RefreshExpiresAt: now.Add(24 * time.Hour),
	}, nil
}

func (f fakeTokenService) ParseAccessToken(_ string) (domain.SessionClaims, error) {
	if f.parseErr != nil {
		return domain.SessionClaims{}, f.parseErr
	}
	return domain.SessionClaims{PublicID: "public-id", Name: "Diego", RefreshToken: "refresh-token"}, nil
}

func (f fakeTokenService) ParseAccessTokenAllowExpired(_ string) (domain.SessionClaims, error) {
	if f.parseExpiredErr != nil {
		return domain.SessionClaims{}, f.parseExpiredErr
	}
	return domain.SessionClaims{PublicID: "public-id", Name: "Diego", RefreshToken: "refresh-token"}, nil
}

func (f fakeTokenService) ValidateRefreshToken(_ string) error {
	return f.validateRefreshErr
}

func (f fakeTokenService) GenerateRefreshToken() (string, error) {
	return "refresh-token", f.refreshErr
}

type fakeClock struct {
	now time.Time
}

func (f fakeClock) Now() time.Time {
	return f.now
}
