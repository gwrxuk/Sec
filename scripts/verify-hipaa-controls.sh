#!/bin/bash
# ══════════════════════════════════════════════════════════════════════════════
# HIPAA CONTROLS VERIFICATION SCRIPT
# ══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

check() {
    local name="$1"
    local condition="$2"
    local requirement="$3"
    
    if eval "$condition"; then
        echo -e "${GREEN}[PASS]${NC} $name"
        ((PASS_COUNT++))
    else
        echo -e "${RED}[FAIL]${NC} $name"
        echo "       Requirement: $requirement"
        ((FAIL_COUNT++))
    fi
}

warn() {
    local name="$1"
    local note="$2"
    
    echo -e "${YELLOW}[WARN]${NC} $name"
    echo "       Note: $note"
    ((WARN_COUNT++))
}

echo ""
echo "══════════════════════════════════════════════════════════════════"
echo "                    HIPAA Controls Verification"
echo "══════════════════════════════════════════════════════════════════"
echo ""

# § 164.312(a)(1) - Access Control
echo "§ 164.312(a)(1) - Access Control"
echo "─────────────────────────────────────────────────────────────────"

check "Unique User Identification" \
    "grep -q 'uuid-ossp' $PROJECT_DIR/services/postgres/init/01-init-database.sql" \
    "Each user must have a unique identifier"

check "Automatic Logoff" \
    "grep -q 'idle_in_transaction_session_timeout' $PROJECT_DIR/services/postgres/postgresql.conf" \
    "Inactive sessions must be terminated"

check "Encryption Controls" \
    "grep -q 'pgcrypto' $PROJECT_DIR/services/postgres/init/01-init-database.sql" \
    "ePHI must be encrypted"

# § 164.312(b) - Audit Controls
echo ""
echo "§ 164.312(b) - Audit Controls"
echo "─────────────────────────────────────────────────────────────────"

check "Audit Logging Enabled" \
    "grep -q 'AUDIT_LOG_ENABLED=true' $PROJECT_DIR/docker-compose.yml" \
    "Activity must be logged"

check "Audit Log Retention (7 years)" \
    "grep -q 'RETENTION_DAYS=2555' $PROJECT_DIR/docker-compose.yml" \
    "Logs must be retained for required period"

check "Tamper-Evident Logging" \
    "grep -q 'TAMPER_PROOF=true' $PROJECT_DIR/docker-compose.yml" \
    "Audit logs must be tamper-evident"

check "Database Audit Trigger" \
    "grep -q 'audit.log_changes' $PROJECT_DIR/services/postgres/init/01-init-database.sql" \
    "Data changes must be audited"

# § 164.312(c)(1) - Integrity
echo ""
echo "§ 164.312(c)(1) - Integrity"
echo "─────────────────────────────────────────────────────────────────"

check "Hash Chain Integrity" \
    "grep -q 'generateChainedHash' $PROJECT_DIR/services/api/src/middleware/auditLogger.js" \
    "Data integrity must be verifiable"

# § 164.312(d) - Authentication
echo ""
echo "§ 164.312(d) - Person or Entity Authentication"
echo "─────────────────────────────────────────────────────────────────"

check "Strong Password Hashing" \
    "grep -q 'bcrypt' $PROJECT_DIR/services/api/src/routes/auth.js" \
    "Passwords must be securely hashed"

check "Password Complexity" \
    "grep -q 'PASSWORD_MIN_LENGTH = 12' $PROJECT_DIR/services/api/src/routes/auth.js" \
    "Password complexity must be enforced"

check "Account Lockout" \
    "grep -q 'failedAttempts >= 5' $PROJECT_DIR/services/api/src/routes/auth.js" \
    "Brute force protection required"

check "JWT Authentication" \
    "grep -q 'jsonwebtoken' $PROJECT_DIR/services/api/package.json" \
    "Token-based authentication implemented"

# § 164.312(e)(1) - Transmission Security
echo ""
echo "§ 164.312(e)(1) - Transmission Security"
echo "─────────────────────────────────────────────────────────────────"

check "TLS Configuration" \
    "grep -q 'TLSv1.2' $PROJECT_DIR/services/nginx/nginx.conf" \
    "TLS 1.2+ required for transmission"

check "Strong Ciphers" \
    "grep -q 'ECDHE-' $PROJECT_DIR/services/nginx/nginx.conf" \
    "Strong cipher suites required"

check "HSTS Enabled" \
    "grep -q 'Strict-Transport-Security' $PROJECT_DIR/services/nginx/conf.d/default.conf" \
    "HSTS must be enabled"

check "PostgreSQL SSL Required" \
    "grep -q 'hostssl' $PROJECT_DIR/services/postgres/pg_hba.conf" \
    "Database connections must use SSL"

check "Redis TLS" \
    "grep -q 'tls-port' $PROJECT_DIR/services/redis/redis.conf" \
    "Cache connections must use TLS"

# Summary
echo ""
echo "══════════════════════════════════════════════════════════════════"
echo "                          Summary"
echo "══════════════════════════════════════════════════════════════════"
echo ""
echo -e "Passed: ${GREEN}$PASS_COUNT${NC}"
echo -e "Warnings: ${YELLOW}$WARN_COUNT${NC}"
echo -e "Failed: ${RED}$FAIL_COUNT${NC}"
echo ""

if [ $FAIL_COUNT -eq 0 ]; then
    echo -e "${GREEN}All HIPAA technical safeguards verified!${NC}"
    exit 0
else
    echo -e "${RED}Some controls need attention. Review failed items above.${NC}"
    exit 1
fi

