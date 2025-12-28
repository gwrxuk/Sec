# ══════════════════════════════════════════════════════════════════════════════
# AUDIT LOG COLLECTOR - Centralized Compliance Logging
# ══════════════════════════════════════════════════════════════════════════════
#
# Features:
# - Collects logs from all services
# - Provides tamper-evident storage
# - 7-year retention for HIPAA compliance
# - Log archival and rotation
#
# ══════════════════════════════════════════════════════════════════════════════

FROM alpine:3.19

# Security labels
LABEL security.compliance="HIPAA,SOC2" \
      security.hardened="true" \
      security.purpose="audit-logging"

# Install required packages
RUN apk upgrade --no-cache && \
    apk add --no-cache \
        bash \
        openssl \
        jq \
        coreutils \
        gzip \
        findutils && \
    # Create non-root user
    addgroup -g 1000 -S audit && \
    adduser -u 1000 -S audit -G audit -h /app -s /sbin/nologin && \
    # Create directories
    mkdir -p /var/log/audit /var/log/archive /app && \
    chown -R audit:audit /var/log/audit /var/log/archive /app

# Copy collector script
COPY collector.sh /app/collector.sh
RUN chmod 755 /app/collector.sh && chown audit:audit /app/collector.sh

WORKDIR /app

# Switch to non-root user
USER audit

# Volume for audit logs
VOLUME ["/var/log/audit", "/var/log/archive"]

# Health check
HEALTHCHECK --interval=60s --timeout=10s --retries=3 \
    CMD test -f /var/log/audit/.healthy || exit 1

ENTRYPOINT ["/app/collector.sh"]

