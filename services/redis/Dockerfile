# ══════════════════════════════════════════════════════════════════════════════
# REDIS CACHE - Security Hardened with TLS
# ══════════════════════════════════════════════════════════════════════════════
#
# Features:
# - TLS encryption for all connections
# - Password authentication
# - Persistence with AOF
# - Memory limits
#
# ══════════════════════════════════════════════════════════════════════════════

FROM redis:7-alpine

# Security labels
LABEL security.compliance="HIPAA,SOC2" \
      security.hardened="true"

# Install TLS support
RUN apk upgrade --no-cache && \
    apk add --no-cache \
        openssl \
        ca-certificates && \
    # Create directories
    mkdir -p /etc/redis/tls /data && \
    chown -R redis:redis /etc/redis /data

# Copy configuration
COPY redis.conf /usr/local/etc/redis/redis.conf

# Set permissions
RUN chmod 600 /usr/local/etc/redis/redis.conf && \
    chown redis:redis /usr/local/etc/redis/redis.conf

# Switch to redis user
USER redis

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD redis-cli ping || exit 1

EXPOSE 6379

CMD ["redis-server", "/usr/local/etc/redis/redis.conf"]

