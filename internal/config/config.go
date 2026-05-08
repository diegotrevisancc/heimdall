package config

import "os"

type Config struct {
	Port             string
	DatabaseHost     string
	DatabasePort     string
	DatabaseUser     string
	DatabasePassword string
	DatabaseName     string
	DatabaseSSLMode  string
	JWTSecret        string
}

func Load() Config {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	host := os.Getenv("DATABASE_HOST")
	if host == "" {
		host = "localhost"
	}

	dbPort := os.Getenv("DATABASE_PORT")
	if dbPort == "" {
		dbPort = "5432"
	}

	user := os.Getenv("DATABASE_USER")
	if user == "" {
		user = "heimdall"
	}

	password := os.Getenv("DATABASE_PASSWORD")
	if password == "" {
		password = "heimdall"
	}

	name := os.Getenv("DATABASE_NAME")
	if name == "" {
		name = "heimdall"
	}

	sslMode := os.Getenv("DATABASE_SSLMODE")
	if sslMode == "" {
		sslMode = "disable"
	}

	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret == "" {
		jwtSecret = "change-me-in-production"
	}

	return Config{
		Port:             port,
		DatabaseHost:     host,
		DatabasePort:     dbPort,
		DatabaseUser:     user,
		DatabasePassword: password,
		DatabaseName:     name,
		DatabaseSSLMode:  sslMode,
		JWTSecret:        jwtSecret,
	}
}

func (c Config) DatabaseDSN() string {
	return "host=" + c.DatabaseHost +
		" port=" + c.DatabasePort +
		" user=" + c.DatabaseUser +
		" password=" + c.DatabasePassword +
		" dbname=" + c.DatabaseName +
		" sslmode=" + c.DatabaseSSLMode
}
