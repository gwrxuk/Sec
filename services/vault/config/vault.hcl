# ══════════════════════════════════════════════════════════════════════════════
# HASHICORP VAULT CONFIGURATION - Secrets Management
# ══════════════════════════════════════════════════════════════════════════════
#
# Provides:
# - Centralized secrets management
# - Dynamic credentials
# - Encryption as a service
# - Audit logging
#
# HIPAA § 164.312(a)(2)(iv) - Encryption Controls
# SOC 2 CC6.6 - Cryptographic Key Management
#
# ══════════════════════════════════════════════════════════════════════════════

# Storage backend
storage "file" {
  path = "/vault/data"
}

# Listener configuration
listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_disable     = false
  tls_cert_file   = "/vault/config/tls/vault.crt"
  tls_key_file    = "/vault/config/tls/vault.key"
  tls_min_version = "tls12"
  
  # Client certificate authentication (optional)
  # tls_require_and_verify_client_cert = true
  # tls_client_ca_file = "/vault/config/tls/ca.crt"
}

# API address
api_addr = "https://vault:8200"

# Cluster address (for HA)
# cluster_addr = "https://vault:8201"

# Disable memory locking (enable in production with proper permissions)
disable_mlock = false

# UI disabled for security
ui = false

# Telemetry
telemetry {
  disable_hostname = true
  prometheus_retention_time = "30s"
}

# Log level
log_level = "info"
log_format = "json"

# Default lease duration
default_lease_ttl = "1h"
max_lease_ttl = "24h"

