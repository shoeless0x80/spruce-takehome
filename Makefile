.PHONY: run test demo seed fmt lint

DATABASE_URL ?= postgres://spruce:spruce@localhost:5432/spruce?sslmode=disable
BASE_URL ?= http://localhost:8080
# Matches docker-compose.yml. Do not use this value on a public host.
DEMO_KEY ?= local-demo-key-not-for-production

run:
	docker compose up --build

test:
	docker compose up -d postgres
	@for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
		docker compose exec -T postgres pg_isready -U spruce -d spruce && break; \
		sleep 1; \
	done
	DATABASE_URL='$(DATABASE_URL)' go test -race ./...

seed:
	DATABASE_URL='$(DATABASE_URL)' go run ./cmd/seed > .demo.env
	@echo "wrote .demo.env"

demo: seed
	bash -c 'set -a; . ./.demo.env; set +a; DEMO_KEY="$(DEMO_KEY)" ./scripts/demo.sh "$(BASE_URL)"'

fmt:
	gofmt -w ./cmd ./internal ./migrations ./tests

lint:
	go vet ./...
