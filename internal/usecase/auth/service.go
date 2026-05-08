package auth

import (
	"context"
	"net/mail"
	"strings"
	"time"

	domain "heimdall/internal/domain/auth"

	"github.com/google/uuid"
)

const (
	accessTokenTTL  = 30 * time.Minute
	refreshTokenTTL = 24 * time.Hour
)

type Service struct {
	users    domain.UserRepository
	sessions domain.SessionRepository
	hasher   domain.PasswordHasher
	tokens   domain.TokenService
	clock    domain.Clock
}

type RegisterInput struct {
	Name     string
	Email    string
	Password string
}

type LoginInput struct {
	Email    string
	Password string
}

type MeOutput struct {
	Name     string `json:"name"`
	PublicID string `json:"public_id"`
}

func NewService(
	users domain.UserRepository,
	sessions domain.SessionRepository,
	hasher domain.PasswordHasher,
	tokens domain.TokenService,
	clock domain.Clock,
) *Service {
	return &Service{
		users:    users,
		sessions: sessions,
		hasher:   hasher,
		tokens:   tokens,
		clock:    clock,
	}
}

func (s *Service) Register(ctx context.Context, input RegisterInput) error {
	name := strings.TrimSpace(input.Name)
	email := strings.TrimSpace(strings.ToLower(input.Email))
	password := strings.TrimSpace(input.Password)

	if name == "" || password == "" {
		return domain.ErrInvalidCredentials
	}

	if _, err := mail.ParseAddress(email); err != nil {
		return domain.ErrInvalidCredentials
	}

	existingUser, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		return err
	}
	if existingUser != nil {
		return domain.ErrEmailAlreadyRegistered
	}

	hashedPassword, err := s.hasher.Hash(password)
	if err != nil {
		return err
	}

	now := s.clock.Now()
	user := &domain.User{
		PublicID:          uuid.NewString(),
		Name:              name,
		Email:             email,
		Password:          hashedPassword,
		PasswordChangedAt: now,
	}

	return s.users.Create(ctx, user)
}

func (s *Service) Login(ctx context.Context, input LoginInput) (domain.AuthenticatedUser, domain.Tokens, error) {
	email := strings.TrimSpace(strings.ToLower(input.Email))
	password := strings.TrimSpace(input.Password)

	user, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		return domain.AuthenticatedUser{}, domain.Tokens{}, err
	}
	if user == nil || !s.hasher.Compare(user.Password, password) {
		return domain.AuthenticatedUser{}, domain.Tokens{}, domain.ErrInvalidCredentials
	}

	refreshToken, err := s.tokens.GenerateRefreshToken()
	if err != nil {
		return domain.AuthenticatedUser{}, domain.Tokens{}, err
	}

	now := s.clock.Now()
	sessionTokens, err := s.tokens.Generate(*user, refreshToken, now)
	if err != nil {
		return domain.AuthenticatedUser{}, domain.Tokens{}, err
	}

	session := &domain.Session{
		UserID:              user.ID,
		SessionToken:        sessionTokens.AccessToken,
		RefreshSessionToken: sessionTokens.RefreshToken,
		SessionExpiresAt:    sessionTokens.AccessExpiresAt,
		RefreshExpiresAt:    sessionTokens.RefreshExpiresAt,
	}

	if err := s.sessions.Create(ctx, session); err != nil {
		return domain.AuthenticatedUser{}, domain.Tokens{}, err
	}

	return domain.AuthenticatedUser{
		ID:       user.ID,
		PublicID: user.PublicID,
		Name:     user.Name,
		Email:    user.Email,
	}, sessionTokens, nil
}

func (s *Service) Logout(ctx context.Context, user domain.AuthenticatedUser) error {
	if user.ID == 0 {
		foundUser, err := s.users.FindByPublicID(ctx, user.PublicID)
		if err != nil {
			return err
		}
		if foundUser == nil {
			return domain.ErrUnauthorized
		}
		user.ID = foundUser.ID
	}

	return s.sessions.DeleteByUserID(ctx, user.ID)
}

func (s *Service) Me(_ context.Context, user domain.AuthenticatedUser) MeOutput {
	return MeOutput{
		Name:     user.Name,
		PublicID: user.PublicID,
	}
}

func (s *Service) RefreshSession(ctx context.Context, accessToken string) (domain.AuthenticatedUser, *domain.Tokens, error) {
	claims, err := s.tokens.ParseAccessTokenAllowExpired(accessToken)
	if err != nil {
		return domain.AuthenticatedUser{}, nil, domain.ErrUnauthorized
	}

	session, err := s.sessions.FindByRefreshToken(ctx, claims.RefreshToken)
	if err != nil {
		return domain.AuthenticatedUser{}, nil, err
	}
	if session == nil {
		return domain.AuthenticatedUser{}, nil, domain.ErrUnauthorized
	}

	now := s.clock.Now()
	if !session.RefreshExpiresAt.After(now) {
		return domain.AuthenticatedUser{}, nil, domain.ErrUnauthorized
	}

	if err := s.tokens.ValidateRefreshToken(session.RefreshSessionToken); err != nil {
		return domain.AuthenticatedUser{}, nil, domain.ErrUnauthorized
	}

	user, err := s.users.FindByPublicID(ctx, claims.PublicID)
	if err != nil {
		return domain.AuthenticatedUser{}, nil, err
	}
	if user == nil {
		return domain.AuthenticatedUser{}, nil, domain.ErrUnauthorized
	}

	newTokens, err := s.tokens.Generate(*user, session.RefreshSessionToken, now)
	if err != nil {
		return domain.AuthenticatedUser{}, nil, err
	}

	if err := s.sessions.UpdateTokens(ctx, session.ID, newTokens.AccessToken, newTokens.AccessExpiresAt, session.RefreshExpiresAt); err != nil {
		return domain.AuthenticatedUser{}, nil, err
	}
	newTokens.RefreshExpiresAt = session.RefreshExpiresAt

	return domain.AuthenticatedUser{
		ID:       user.ID,
		PublicID: user.PublicID,
		Name:     user.Name,
		Email:    user.Email,
	}, &newTokens, nil
}

func (s *Service) AuthenticateSession(ctx context.Context, accessToken string) (domain.AuthenticatedUser, error) {
	claims, err := s.tokens.ParseAccessToken(accessToken)
	if err != nil {
		return domain.AuthenticatedUser{}, domain.ErrUnauthorized
	}

	session, err := s.sessions.FindBySessionToken(ctx, accessToken)
	if err != nil {
		return domain.AuthenticatedUser{}, err
	}
	if session == nil {
		return domain.AuthenticatedUser{}, domain.ErrUnauthorized
	}

	user, err := s.users.FindByPublicID(ctx, claims.PublicID)
	if err != nil {
		return domain.AuthenticatedUser{}, err
	}
	if user == nil {
		return domain.AuthenticatedUser{}, domain.ErrUnauthorized
	}

	return domain.AuthenticatedUser{
		ID:       user.ID,
		PublicID: user.PublicID,
		Name:     user.Name,
		Email:    user.Email,
	}, nil
}

type SystemClock struct{}

func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}
