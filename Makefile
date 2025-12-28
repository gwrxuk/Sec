# ══════════════════════════════════════════════════════════════════════════════
# COMPLIANCE INFRASTRUCTURE MAKEFILE
# ══════════════════════════════════════════════════════════════════════════════

.PHONY: help init build up down logs scan verify clean

# Default target
help:
	@echo "══════════════════════════════════════════════════════════════════"
	@echo "  Compliance Infrastructure Commands"
	@echo "══════════════════════════════════════════════════════════════════"
	@echo ""
	@echo "  Setup:"
	@echo "    make init      - Initialize secrets and certificates"
	@echo "    make build     - Build all Docker images"
	@echo ""
	@echo "  Operations:"
	@echo "    make up        - Start all services"
	@echo "    make down      - Stop all services"
	@echo "    make restart   - Restart all services"
	@echo "    make logs      - View logs"
	@echo "    make ps        - Show running containers"
	@echo ""
	@echo "  Security:"
	@echo "    make scan      - Run security scans"
	@echo "    make verify    - Verify HIPAA controls"
	@echo "    make audit     - View audit logs"
	@echo ""
	@echo "  Cleanup:"
	@echo "    make clean     - Stop and remove containers"
	@echo "    make clean-all - Remove everything including volumes"
	@echo ""

# ═══════════════════════════════════
# SETUP
# ═══════════════════════════════════

init:
	@echo "Initializing secrets and certificates..."
	@chmod +x scripts/*.sh
	@./scripts/init-secrets.sh

build:
	@echo "Building Docker images..."
	@docker compose build

# ═══════════════════════════════════
# OPERATIONS
# ═══════════════════════════════════

up:
	@echo "Starting services..."
	@docker compose up -d
	@echo "Waiting for services to be healthy..."
	@sleep 5
	@docker compose ps

down:
	@echo "Stopping services..."
	@docker compose down

restart: down up

logs:
	@docker compose logs -f

logs-api:
	@docker compose logs -f api

logs-db:
	@docker compose logs -f postgres

ps:
	@docker compose ps

# ═══════════════════════════════════
# SECURITY
# ═══════════════════════════════════

scan:
	@echo "Running security scans..."
	@chmod +x scripts/security-scan.sh
	@./scripts/security-scan.sh

verify:
	@echo "Verifying HIPAA controls..."
	@chmod +x scripts/verify-hipaa-controls.sh
	@./scripts/verify-hipaa-controls.sh

audit:
	@echo "Recent audit logs:"
	@docker compose exec api cat /var/log/audit/audit-$$(date +%Y-%m-%d).jsonl 2>/dev/null | tail -20 || echo "No audit logs found"

# ═══════════════════════════════════
# CLEANUP
# ═══════════════════════════════════

clean:
	@echo "Cleaning up containers..."
	@docker compose down --remove-orphans

clean-all:
	@echo "Removing everything including volumes..."
	@docker compose down -v --remove-orphans
	@echo "Removing generated secrets and certs..."
	@rm -rf secrets/*.txt certs/*.crt certs/*.key

# ═══════════════════════════════════
# DEVELOPMENT
# ═══════════════════════════════════

dev:
	@echo "Starting in development mode..."
	@docker compose -f docker-compose.yml up

shell-api:
	@docker compose exec api /bin/sh

shell-db:
	@docker compose exec postgres psql -U $$(cat secrets/db_user.txt) -d compliance_db

# ═══════════════════════════════════
# TESTING
# ═══════════════════════════════════

test-health:
	@echo "Testing health endpoints..."
	@curl -sk https://localhost/health || echo "NGINX not ready"
	@curl -sk https://localhost:8443/health || echo "API not ready"

test-api:
	@echo "Testing API endpoints..."
	@curl -sk https://localhost/api/v1/compliance/status | jq .

