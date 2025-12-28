#!/bin/bash
# ══════════════════════════════════════════════════════════════════════════════
# SECRET AND CERTIFICATE INITIALIZATION SCRIPT
# ══════════════════════════════════════════════════════════════════════════════
#
# This script initializes:
# - TLS certificates (self-signed for development)
# - Secret files for Docker secrets
# - Encryption keys
#
# For production: Use proper PKI, HSM, or cloud KMS
#
# ══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# ══════════════════════════════════════════════════════════════════════════════
# CREATE DIRECTORIES
# ══════════════════════════════════════════════════════════════════════════════

log_info "Creating directory structure..."

mkdir -p "$PROJECT_DIR/secrets"
mkdir -p "$PROJECT_DIR/certs"
mkdir -p "$PROJECT_DIR/services/vault/config/tls"
mkdir -p "$PROJECT_DIR/services/postgres/certs"
mkdir -p "$PROJECT_DIR/services/redis/tls"
mkdir -p "$PROJECT_DIR/reports"

# ══════════════════════════════════════════════════════════════════════════════
# GENERATE CA CERTIFICATE
# ══════════════════════════════════════════════════════════════════════════════

log_info "Generating CA certificate..."

if [ ! -f "$PROJECT_DIR/certs/ca.key" ]; then
    openssl genrsa -out "$PROJECT_DIR/certs/ca.key" 4096
    
    openssl req -new -x509 \
        -days 3650 \
        -key "$PROJECT_DIR/certs/ca.key" \
        -out "$PROJECT_DIR/certs/ca.crt" \
        -subj "/C=US/ST=State/L=City/O=Organization/OU=Security/CN=Compliance CA"
    
    log_info "CA certificate generated"
else
    log_warn "CA certificate already exists, skipping..."
fi

# ══════════════════════════════════════════════════════════════════════════════
# GENERATE SERVER CERTIFICATES
# ══════════════════════════════════════════════════════════════════════════════

generate_cert() {
    local name="$1"
    local cn="$2"
    local san="$3"
    local output_dir="$4"
    
    if [ ! -f "$output_dir/$name.key" ]; then
        log_info "Generating certificate for: $name"
        
        # Generate key
        openssl genrsa -out "$output_dir/$name.key" 2048
        
        # Create CSR config
        cat > "/tmp/$name-csr.conf" <<EOF
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = req_ext

[dn]
C = US
ST = State
L = City
O = Organization
OU = Security
CN = $cn

[req_ext]
subjectAltName = $san
EOF
        
        # Generate CSR
        openssl req -new \
            -key "$output_dir/$name.key" \
            -out "/tmp/$name.csr" \
            -config "/tmp/$name-csr.conf"
        
        # Create extension config
        cat > "/tmp/$name-ext.conf" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = $san
EOF
        
        # Sign with CA
        openssl x509 -req \
            -in "/tmp/$name.csr" \
            -CA "$PROJECT_DIR/certs/ca.crt" \
            -CAkey "$PROJECT_DIR/certs/ca.key" \
            -CAcreateserial \
            -out "$output_dir/$name.crt" \
            -days 365 \
            -sha256 \
            -extfile "/tmp/$name-ext.conf"
        
        # Copy CA cert
        cp "$PROJECT_DIR/certs/ca.crt" "$output_dir/ca.crt"
        
        # Cleanup
        rm -f "/tmp/$name-csr.conf" "/tmp/$name.csr" "/tmp/$name-ext.conf"
        
        log_info "Certificate generated: $name"
    else
        log_warn "Certificate already exists: $name, skipping..."
    fi
}

# Generate server certificate for nginx
generate_cert "server" "localhost" "DNS:localhost,DNS:nginx,DNS:api,IP:127.0.0.1" "$PROJECT_DIR/certs"

# Generate PostgreSQL certificate
generate_cert "server" "postgres" "DNS:localhost,DNS:postgres,IP:127.0.0.1" "$PROJECT_DIR/services/postgres/certs"

# Generate Redis certificate
generate_cert "redis" "redis" "DNS:localhost,DNS:redis,IP:127.0.0.1" "$PROJECT_DIR/services/redis/tls"

# Generate Vault certificate
generate_cert "vault" "vault" "DNS:localhost,DNS:vault,IP:127.0.0.1" "$PROJECT_DIR/services/vault/config/tls"

# ══════════════════════════════════════════════════════════════════════════════
# GENERATE SECRETS
# ══════════════════════════════════════════════════════════════════════════════

log_info "Generating secrets..."

generate_secret() {
    local name="$1"
    local length="${2:-32}"
    local file="$PROJECT_DIR/secrets/$name.txt"
    
    if [ ! -f "$file" ]; then
        openssl rand -base64 "$length" | tr -d '\n' > "$file"
        chmod 600 "$file"
        log_info "Secret generated: $name"
    else
        log_warn "Secret already exists: $name, skipping..."
    fi
}

# Generate secrets
generate_secret "encryption_key" 32
generate_secret "jwt_secret" 64

# Database credentials
if [ ! -f "$PROJECT_DIR/secrets/db_user.txt" ]; then
    echo "compliance_user" > "$PROJECT_DIR/secrets/db_user.txt"
    chmod 600 "$PROJECT_DIR/secrets/db_user.txt"
fi

if [ ! -f "$PROJECT_DIR/secrets/db_password.txt" ]; then
    openssl rand -base64 24 | tr -d '\n' > "$PROJECT_DIR/secrets/db_password.txt"
    chmod 600 "$PROJECT_DIR/secrets/db_password.txt"
fi

# Database URL
if [ ! -f "$PROJECT_DIR/secrets/db_url.txt" ]; then
    DB_USER=$(cat "$PROJECT_DIR/secrets/db_user.txt")
    DB_PASS=$(cat "$PROJECT_DIR/secrets/db_password.txt")
    echo "postgresql://${DB_USER}:${DB_PASS}@postgres:5432/compliance_db?sslmode=require" > "$PROJECT_DIR/secrets/db_url.txt"
    chmod 600 "$PROJECT_DIR/secrets/db_url.txt"
fi

# ══════════════════════════════════════════════════════════════════════════════
# SET PERMISSIONS
# ══════════════════════════════════════════════════════════════════════════════

log_info "Setting secure permissions..."

chmod 700 "$PROJECT_DIR/secrets"
chmod 600 "$PROJECT_DIR/secrets/"*
chmod 700 "$PROJECT_DIR/certs"
chmod 600 "$PROJECT_DIR/certs/"*.key
chmod 644 "$PROJECT_DIR/certs/"*.crt

# ══════════════════════════════════════════════════════════════════════════════
# CREATE GITIGNORE
# ══════════════════════════════════════════════════════════════════════════════

log_info "Creating .gitignore for secrets..."

cat > "$PROJECT_DIR/secrets/.gitignore" <<EOF
# Ignore all secrets
*
!.gitignore
EOF

cat > "$PROJECT_DIR/certs/.gitignore" <<EOF
# Ignore private keys
*.key
*.pem
!.gitignore
EOF

# ══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ══════════════════════════════════════════════════════════════════════════════

echo ""
log_info "═══════════════════════════════════════════════════════════════════"
log_info "Initialization complete!"
log_info "═══════════════════════════════════════════════════════════════════"
echo ""
log_info "Generated files:"
echo "  - CA Certificate: $PROJECT_DIR/certs/ca.crt"
echo "  - Server Certificate: $PROJECT_DIR/certs/server.crt"
echo "  - Secrets: $PROJECT_DIR/secrets/"
echo ""
log_warn "IMPORTANT: These are development certificates."
log_warn "For production, use proper PKI certificates from a trusted CA."
echo ""
log_info "Next steps:"
echo "  1. docker compose up -d"
echo "  2. docker compose ps"
echo "  3. curl -k https://localhost/health"
echo ""

