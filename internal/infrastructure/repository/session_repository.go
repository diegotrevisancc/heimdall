package repository

import (
	"context"
	"time"

	domain "heimdall/internal/domain/auth"

	"gorm.io/gorm"
)

type SessionRepository struct {
	db *gorm.DB
}

func NewSessionRepository(db *gorm.DB) *SessionRepository {
	return &SessionRepository{db: db}
}

func (r *SessionRepository) Create(ctx context.Context, session *domain.Session) error {
	return r.db.WithContext(ctx).Create(session).Error
}

func (r *SessionRepository) FindBySessionToken(ctx context.Context, sessionToken string) (*domain.Session, error) {
	var session domain.Session

	err := r.db.WithContext(ctx).
		Where("session_token = ?", sessionToken).
		First(&session).Error
	if err == gorm.ErrRecordNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &session, nil
}

func (r *SessionRepository) FindByRefreshToken(ctx context.Context, refreshToken string) (*domain.Session, error) {
	var session domain.Session

	err := r.db.WithContext(ctx).
		Where("refresh_session_token = ?", refreshToken).
		First(&session).Error
	if err == gorm.ErrRecordNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &session, nil
}

func (r *SessionRepository) DeleteByUserID(ctx context.Context, userID uint) error {
	return r.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&domain.Session{}).Error
}

func (r *SessionRepository) UpdateTokens(ctx context.Context, sessionID uint, sessionToken string, sessionExpiresAt, refreshExpiresAt time.Time) error {
	return r.db.WithContext(ctx).
		Model(&domain.Session{}).
		Where("id = ?", sessionID).
		Updates(map[string]any{
			"session_token":      sessionToken,
			"session_expires_at": sessionExpiresAt,
			"refresh_expires_at": refreshExpiresAt,
		}).Error
}
