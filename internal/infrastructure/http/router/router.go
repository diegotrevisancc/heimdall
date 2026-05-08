package router

import (
	"heimdall/internal/infrastructure/http/handler"
	"heimdall/internal/infrastructure/http/middleware"

	"github.com/gin-gonic/gin"
)

func New(authHandler *handler.AuthHandler, authGuard *middleware.AuthGuard) *gin.Engine {
	engine := gin.Default()

	api := engine.Group("/api/v1")
	api.POST("/register", authHandler.Register)
	api.POST("/login", authHandler.Login)

	private := api.Group("/")
	private.Use(authGuard.Middleware())
	private.POST("/logout", authHandler.Logout)
	private.GET("/me", authHandler.Me)

	return engine
}
