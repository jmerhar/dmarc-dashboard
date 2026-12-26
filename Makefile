.PHONY: install dev up down logs shell build test test-backend test-frontend test-integration \
        coverage lint openapi contract check migrate revision app-icons screenshot release clean

VENV := backend/.venv

# help, devtools-update, coverage-tooling, devtools-check, node-modules and lockfile come from
# jmerhar/devtools; make fetches them on the first run and whenever devtools.toml changes.
.DEFAULT_GOAL := help
include .devtools/make/devtools.mk
.devtools/make/devtools.mk: devtools.toml bin/devtools-fetch.sh
	bin/devtools-fetch.sh

##@ Setup

install: venv ## Create the backend virtualenv and install the frontend packages
	backend/.venv/bin/pip install --quiet --upgrade pip
	backend/.venv/bin/pip install --quiet -e "backend[test]"
	$(MAKE) node-modules

##@ Development

dev: ## Start the stack with hot reload (API on :8000, interface on :5173)
	.devtools/bin/dev.sh

up: ## Build and start the production stack
	docker compose -f docker-compose.yml -f docker-compose.build.yml up --build -d
	@echo "Interface: http://127.0.0.1:8000"

down: ## Stop the stack, keeping the data
	docker compose down

logs: ## Follow the containers' logs
	docker compose logs -f

shell: ## Open a shell in the running container
	docker compose exec dmarc-dashboard sh

build: ## Build the image without starting anything
	docker compose -f docker-compose.yml -f docker-compose.build.yml build

##@ Testing

test: test-backend test-frontend ## Run both test suites

test-backend: ## Run the backend suite (ARGS pass through to pytest)
	bin/test-backend.sh $(ARGS)

test-frontend: ## Type-check the interface and run its suite
	bin/test-frontend.sh $(ARGS)

test-integration: ## Run the backend tests against a GreenMail container (needs Docker)
	bin/test-backend.sh -m integration tests/integration $(ARGS)

coverage: ## Run both suites with coverage and print the combined summary
	bin/coverage.sh --format md

lint: ## ShellCheck, ruff, the lockfile, versions, compose files, and ESLint on the interface
	.devtools/bin/lint.sh
	npm --prefix frontend run lint

openapi: ## Re-export the API schema and regenerate the interface's types
	.devtools/bin/openapi.sh

contract: openapi ## Check the committed schema and generated types are up to date
	@git diff --exit-code frontend/openapi.json frontend/src/lib/api-types.ts \
		|| (echo "The schema or the types changed: commit them." >&2; exit 1)

check: lint contract coverage ## Everything (gate a commit on this)

##@ Database

migrate: ## Apply migrations to the development database in data/
	bin/migrate.sh

revision: ## Create a migration from the models: make revision M="add a column"
	bin/migrate.sh revision --autogenerate -m "$(M)"

##@ Releasing

app-icons: ## Render the home-screen icons from frontend/icons/app-icon.svg (needs rsvg-convert)
	.devtools/bin/app-icons.sh

screenshot: ## Render docs/screenshot.png from synthetic reports (needs Chrome)
	$(VENV)/bin/python bin/demo.py

release: ## Cut a release: make release V=X.Y.Z (commits and tags; pushing publishes)
	.devtools/bin/release.sh $(V)

##@ Housekeeping

clean: ## Remove test, coverage and build output
	rm -rf backend/htmlcov backend/coverage.json backend/coverage.xml backend/.coverage* \
		backend/junit backend/.pytest_cache frontend/coverage frontend/dist
