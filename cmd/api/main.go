package main

import (
	"fmt"
	"log"

	"heimdall/internal/config"
	"heimdall/internal/infrastructure/database"
	"heimdall/internal/infrastructure/database/migrations"
	httpHandler "heimdall/internal/infrastructure/http/handler"
	"heimdall/internal/infrastructure/http/middleware"
	"heimdall/internal/infrastructure/http/router"
	"heimdall/internal/infrastructure/repository"
	"heimdall/internal/infrastructure/security"
	usecase "heimdall/internal/usecase/auth"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func main() {
	if err := runMain(); err != nil {
		log.Fatalf("failed to start server: %v", err)
	}
}

type openDatabaseFunc func(dsn string) (*gorm.DB, error)
type migrateFunc func(db *gorm.DB) error

type engineRunner interface {
	Run(engine *gin.Engine, address string) error
}

type ginEngineRunner struct{}

var (
	loadConfig   = config.Load
	openDatabase = database.Open
	runMigrate   = migrations.Run
	runGinEngine = func(engine *gin.Engine, address string) error {
		return engine.Run(address)
	}
)

func (ginEngineRunner) Run(engine *gin.Engine, address string) error {
	return runGinEngine(engine, address)
}

func runMain() error {
	return run(loadConfig(), openDatabase, runMigrate, ginEngineRunner{})
}

func run(cfg config.Config, openDB openDatabaseFunc, migrate migrateFunc, runner engineRunner) error {
	db, err := openDB(cfg.DatabaseDSN())
	if err != nil {
		return fmt.Errorf("initialize database: %w", err)
	}

	if err := migrate(db); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}

	engine := buildEngine(cfg, db)
	if err := runner.Run(engine, ":"+cfg.Port); err != nil {
		return fmt.Errorf("run engine: %w", err)
	}

	return nil
}

func buildEngine(cfg config.Config, db *gorm.DB) *gin.Engine {
	authService := newAuthService(db, cfg.JWTSecret)
	authHandler := httpHandler.NewAuthHandler(authService)
	authGuard := middleware.NewAuthGuard(authService, authService)
	return router.New(authHandler, authGuard)
}

func newAuthService(db *gorm.DB, jwtSecret string) *usecase.Service {
	userRepository := repository.NewUserRepository(db)
	sessionRepository := repository.NewSessionRepository(db)
	hasher := security.Argon2IDHasher{}
	tokenService := security.NewJWTService(jwtSecret)

	return usecase.NewService(
		userRepository,
		sessionRepository,
		hasher,
		tokenService,
		usecase.SystemClock{},
	)
}
