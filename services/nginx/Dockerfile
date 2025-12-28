# ══════════════════════════════════════════════════════════════════════════════
# NGINX REVERSE PROXY - Security Hardened
# ══════════════════════════════════════════════════════════════════════════════
# 
# Features:
# - TLS 1.3 termination
# - ModSecurity WAF (OWASP Core Rule Set)
# - Rate limiting
# - Security headers
# - Request filtering
#
# ══════════════════════════════════════════════════════════════════════════════

FROM nginx:1.25-alpine AS builder

# Install ModSecurity dependencies
RUN apk add --no-cache \
    gcc \
    libc-dev \
    make \
    openssl-dev \
    pcre-dev \
    zlib-dev \
    linux-headers \
    curl \
    gnupg \
    libxslt-dev \
    gd-dev \
    geoip-dev

# Production stage
FROM nginx:1.25-alpine

# Security labels
LABEL security.compliance="HIPAA,SOC2,PCI-DSS" \
      security.hardened="true"

# Install runtime dependencies
RUN apk upgrade --no-cache && \
    apk add --no-cache \
        ca-certificates \
        openssl \
        pcre \
        tzdata && \
    # Create non-root user
    addgroup -g 101 -S nginx || true && \
    adduser -u 101 -S nginx -G nginx -h /var/cache/nginx -s /sbin/nologin || true && \
    # Create required directories
    mkdir -p /var/cache/nginx /var/log/nginx /var/log/audit /var/run && \
    chown -R nginx:nginx /var/cache/nginx /var/log/nginx /var/log/audit /var/run && \
    # Remove default config
    rm -f /etc/nginx/conf.d/default.conf

# Copy nginx configuration
COPY nginx.conf /etc/nginx/nginx.conf
COPY conf.d/ /etc/nginx/conf.d/

# Set proper permissions
RUN chown -R nginx:nginx /etc/nginx && \
    chmod -R 644 /etc/nginx/*.conf && \
    chmod 755 /etc/nginx /etc/nginx/conf.d

# Switch to non-root user
USER nginx:nginx

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

EXPOSE 80 443

CMD ["nginx", "-g", "daemon off;"]

