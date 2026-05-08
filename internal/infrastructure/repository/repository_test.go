package repository

import (
	"context"
	"testing"
	"time"

	domain "heimdall/internal/domain/auth"
	"heimdall/internal/infrastructure/database/migrations"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestRepositories(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if err := migrations.Run(db); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	userRepository := NewUserRepository(db)
	sessionRepository := NewSessionRepository(db)

	user := &domain.User{
		PublicID:          "public-id",
		Name:              "Diego",
		Email:             "diego@example.com",
		Password:          "secret",
		PasswordChangedAt: time.Now().UTC(),
	}
	if err := userRepository.Create(context.Background(), user); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	foundByEmail, err := userRepository.FindByEmail(context.Background(), user.Email)
	if err != nil || foundByEmail == nil || foundByEmail.PublicID != user.PublicID {
		t.Fatalf("unexpected user by email: %+v %v", foundByEmail, err)
	}
	missingByEmail, err := userRepository.FindByEmail(context.Background(), "missing@example.com")
	if err != nil || missingByEmail != nil {
		t.Fatalf("expected nil missing user by email, got %+v %v", missingByEmail, err)
	}

	foundByPublicID, err := userRepository.FindByPublicID(context.Background(), user.PublicID)
	if err != nil || foundByPublicID == nil || foundByPublicID.Email != user.Email {
		t.Fatalf("unexpected user by public id: %+v %v", foundByPublicID, err)
	}
	missingByPublicID, err := userRepository.FindByPublicID(context.Background(), "missing")
	if err != nil || missingByPublicID != nil {
		t.Fatalf("expected nil missing user by public id, got %+v %v", missingByPublicID, err)
	}

	session := &domain.Session{
		UserID:              user.ID,
		SessionToken:        "access-token",
		RefreshSessionToken: "refresh-token",
		SessionExpiresAt:    time.Now().UTC().Add(time.Hour),
		RefreshExpiresAt:    time.Now().UTC().Add(24 * time.Hour),
	}
	if err := sessionRepository.Create(context.Background(), session); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	foundBySession, err := sessionRepository.FindBySessionToken(context.Background(), "access-token")
	if err != nil || foundBySession == nil {
		t.Fatalf("unexpected session by token: %+v %v", foundBySession, err)
	}
	missingBySession, err := sessionRepository.FindBySessionToken(context.Background(), "missing")
	if err != nil || missingBySession != nil {
		t.Fatalf("expected nil missing session by token, got %+v %v", missingBySession, err)
	}

	foundByRefresh, err := sessionRepository.FindByRefreshToken(context.Background(), "refresh-token")
	if err != nil || foundByRefresh == nil {
		t.Fatalf("unexpected session by refresh token: %+v %v", foundByRefresh, err)
	}
	missingByRefresh, err := sessionRepository.FindByRefreshToken(context.Background(), "missing")
	if err != nil || missingByRefresh != nil {
		t.Fatalf("expected nil missing session by refresh token, got %+v %v", missingByRefresh, err)
	}

	if err := sessionRepository.UpdateTokens(context.Background(), session.ID, "new-access", time.Now().UTC().Add(2*time.Hour), session.RefreshExpiresAt); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	updatedSession, err := sessionRepository.FindBySessionToken(context.Background(), "new-access")
	if err != nil || updatedSession == nil {
		t.Fatalf("unexpected updated session: %+v %v", updatedSession, err)
	}

	if err := sessionRepository.DeleteByUserID(context.Background(), user.ID); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	deletedSession, err := sessionRepository.FindBySessionToken(context.Background(), "new-access")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if deletedSession != nil {
		t.Fatalf("expected session to be deleted, got %+v", deletedSession)
	}

	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if _, err := userRepository.FindByEmail(context.Background(), user.Email); err == nil {
		t.Fatal("expected repository error after closing db")
	}
	if _, err := userRepository.FindByPublicID(context.Background(), user.PublicID); err == nil {
		t.Fatal("expected repository error after closing db")
	}
	if _, err := sessionRepository.FindBySessionToken(context.Background(), "new-access"); err == nil {
		t.Fatal("expected repository error after closing db")
	}
	if _, err := sessionRepository.FindByRefreshToken(context.Background(), "refresh-token"); err == nil {
		t.Fatal("expected repository error after closing db")
	}
}
