# Heimdall

REST API scaffold built with `Gin` and `Gorm` using a clean architecture layout.

## Folder Structure

```text
.
├── cmd
│   └── api
│       └── main.go
├── doc
│   ├── insomnia-export.json
│   └── run-guide.md
├── docs
│   └── 001-auth.md
├── docker-compose.yml
├── internal
│   ├── domain
│   │   └── auth
│   │       ├── entity.go
│   │       ├── errors.go
│   │       ├── repository.go
│   │       └── service.go
│   ├── config
│   │   └── config.go
│   ├── infrastructure
│   │   ├── database
│   │   │   └── gorm.go
│   │   ├── database
│   │   │   └── migrations
│   │   │       └── migrations.go
│   │   └── http
│   │       ├── handler
│   │       │   └── auth_handler.go
│   │       ├── middleware
│   │       │   └── auth_guard.go
│   │       └── router
│   │           └── router.go
│   │   ├── repository
│   │   │   ├── session_repository.go
│   │   │   └── user_repository.go
│   │   └── security
│   │       ├── argon2id.go
│   │       └── jwt.go
│   └── usecase
│       └── auth
│           └── service.go
└── go.mod
```

## Environment

```bash
PORT=8080
DATABASE_HOST=localhost
DATABASE_PORT=5432
DATABASE_USER=heimdall
DATABASE_PASSWORD=heimdall
DATABASE_NAME=heimdall
DATABASE_SSLMODE=disable
JWT_SECRET=change-me-in-production
```

## Run

```bash
go run ./cmd/api
```

The API starts on `:8080` by default.

## Docker

Start Postgres:

```bash
docker compose up -d
```

Then run the API locally with the environment variables above, or point `DATABASE_HOST` to the `postgres` service name when running the app inside the same compose network.

## Instructions

See [doc/run-guide.md](/home/diego-trevisan/Documents/heimdall/doc/run-guide.md) for a dedicated run guide.
See [001-auth.md](/home/diego-trevisan/Documents/heimdall/docs/001-auth.md) for the auth feature documentation.

## Routes

- `POST /api/v1/register`
- `POST /api/v1/login`
- `POST /api/v1/logout`
- `GET /api/v1/me`
