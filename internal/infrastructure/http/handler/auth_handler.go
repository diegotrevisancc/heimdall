package handler

import (
	"context"
	"errors"
	"net/http"

	domain "heimdall/internal/domain/auth"
	usecase "heimdall/internal/usecase/auth"

	"github.com/gin-gonic/gin"
)

type AuthHandler struct {
	service AuthService
}

type AuthService interface {
	Register(ctx context.Context, input usecase.RegisterInput) error
	Login(ctx context.Context, input usecase.LoginInput) (domain.AuthenticatedUser, domain.Tokens, error)
	Logout(ctx context.Context, user domain.AuthenticatedUser) error
	Me(ctx context.Context, user domain.AuthenticatedUser) usecase.MeOutput
}

type registerRequest struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func NewAuthHandler(service AuthService) *AuthHandler {
	return &AuthHandler{service: service}
}

func (h *AuthHandler) Register(c *gin.Context) {
	var request registerRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	err := h.service.Register(c.Request.Context(), usecase.RegisterInput{
		Name:     request.Name,
		Email:    request.Email,
		Password: request.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrEmailAlreadyRegistered):
			c.JSON(http.StatusConflict, gin.H{"error": "email already registered"})
		case errors.Is(err, domain.ErrInvalidCredentials):
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid registration payload"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		}
		return
	}

	c.JSON(http.StatusCreated, gin.H{})
}

func (h *AuthHandler) Login(c *gin.Context) {
	var request loginRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	user, tokens, err := h.service.Login(c.Request.Context(), usecase.LoginInput{
		Email:    request.Email,
		Password: request.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidCredentials):
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"user": gin.H{
			"name":      user.Name,
			"public_id": user.PublicID,
		},
		"tokens": tokens,
	})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	user, ok := authenticatedUserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	if err := h.service.Logout(c.Request.Context(), user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}

	c.Status(http.StatusNoContent)
	c.Writer.WriteHeaderNow()
}

func (h *AuthHandler) Me(c *gin.Context) {
	user, ok := authenticatedUserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	c.JSON(http.StatusOK, h.service.Me(c.Request.Context(), user))
}

func authenticatedUserFromContext(c *gin.Context) (domain.AuthenticatedUser, bool) {
	value, exists := c.Get(string(domain.UserContextKey))
	if !exists {
		return domain.AuthenticatedUser{}, false
	}

	user, ok := value.(domain.AuthenticatedUser)
	return user, ok
}
