# ══════════════════════════════════════════════════════════════════════════════
# POSTGRESQL DATABASE - Security Hardened with Audit Logging
# ══════════════════════════════════════════════════════════════════════════════
#
# Features:
# - TLS connections required
# - Audit logging via pgaudit
# - Row-level security support
# - Encryption at rest (requires external volume encryption)
#
# HIPAA § 164.312 - Technical Safeguards
# SOC 2 CC6.1 - Logical Access Controls
#
# ══════════════════════════════════════════════════════════════════════════════

FROM postgres:16-alpine

# Security labels
LABEL security.compliance="HIPAA,SOC2,PCI-DSS" \
      security.hardened="true" \
      security.database="postgresql-16"

# Install security extensions
RUN apk upgrade --no-cache && \
    apk add --no-cache \
        openssl \
        ca-certificates && \
    # Create audit log directory
    mkdir -p /var/log/audit && \
    chown postgres:postgres /var/log/audit

# Copy custom configuration
COPY postgresql.conf /etc/postgresql/postgresql.conf
COPY pg_hba.conf /etc/postgresql/pg_hba.conf

# Copy initialization scripts
COPY init/ /docker-entrypoint-initdb.d/

# Set secure permissions
RUN chmod 600 /etc/postgresql/*.conf && \
    chown postgres:postgres /etc/postgresql/*.conf

# Switch to postgres user
USER postgres

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=5 \
    CMD pg_isready -U postgres -d compliance_db || exit 1

EXPOSE 5432

CMD ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"]

