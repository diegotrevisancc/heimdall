package middleware

import (
	"net/http"
	"strings"

	domain "heimdall/internal/domain/auth"

	"github.com/gin-gonic/gin"
)

type AuthGuard struct {
	validator domain.SessionAuthenticator
	refresher domain.SessionRefresher
}

func NewAuthGuard(validator domain.SessionAuthenticator, refresher domain.SessionRefresher) *AuthGuard {
	return &AuthGuard{
		validator: validator,
		refresher: refresher,
	}
}

func (g *AuthGuard) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := extractBearerToken(c.GetHeader("Authorization"))
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization token"})
			return
		}

		user, err := g.validator.AuthenticateSession(c.Request.Context(), token)
		if err == nil {
			c.Set(string(domain.UserContextKey), user)
			c.Next()
			return
		}

		user, newTokens, refreshErr := g.refresher.RefreshSession(c.Request.Context(), token)
		if refreshErr != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}

		c.Header("X-Refreshed-Token", newTokens.AccessToken)
		c.Set(string(domain.UserContextKey), user)
		c.Next()
	}
}

func extractBearerToken(header string) string {
	const prefix = "Bearer "

	if !strings.HasPrefix(header, prefix) {
		return ""
	}

	return strings.TrimSpace(strings.TrimPrefix(header, prefix))
}
