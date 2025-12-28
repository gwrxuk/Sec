# 🛡️ Security & Compliance Framework

A Docker-based infrastructure designed for **HIPAA**, **SOC 2**, **PCI-DSS**, and **GDPR** compliance.

## 📋 Compliance Coverage

| Framework | Status | Key Controls |
|-----------|--------|--------------|
| **HIPAA** | ✅ Ready | PHI encryption, audit trails, access controls, BAA support |
| **SOC 2** | ✅ Ready | Security, availability, confidentiality, privacy controls |
| **PCI-DSS** | ✅ Ready | Cardholder data protection, network segmentation |
| **GDPR** | ✅ Ready | Data subject rights, consent management, DPO support |

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         EXTERNAL NETWORK                            │
└────────────────────────────────┬────────────────────────────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │     NGINX + WAF         │
                    │   (TLS Termination)     │
                    └────────────┬────────────┘
                                 │
┌────────────────────────────────┼────────────────────────────────────┐
│                       INTERNAL NETWORK                              │
│                                │                                    │
│  ┌─────────────┐    ┌─────────▼─────────┐    ┌─────────────┐       │
│  │   Vault     │◄───│    API Service    │───►│   Redis     │       │
│  │  (Secrets)  │    │  (Node.js/TLS)    │    │  (TLS/AOF)  │       │
│  └─────────────┘    └─────────┬─────────┘    └─────────────┘       │
│                               │                                     │
│                    ┌──────────▼──────────┐                         │
│                    │    PostgreSQL       │                         │
│                    │ (Encrypted/Audit)   │                         │
│                    └─────────────────────┘                         │
└─────────────────────────────────────────────────────────────────────┘
                                 │
┌────────────────────────────────┼────────────────────────────────────┐
│                     MONITORING NETWORK                              │
│                                │                                    │
│  ┌─────────────┐    ┌─────────▼─────────┐    ┌─────────────┐       │
│  │   Trivy     │    │  Audit Collector  │───►│  Archives   │       │
│  │  (Scanner)  │    │  (7yr Retention)  │    │  (Immutable)│       │
│  └─────────────┘    └───────────────────┘    └─────────────┘       │
└─────────────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- Docker Engine 24.0+
- Docker Compose v2.20+
- OpenSSL (for certificate generation)

### Initial Setup

```bash
# 1. Clone and navigate to project
cd soc

# 2. Generate certificates and secrets
./scripts/init-secrets.sh

# 3. Start the infrastructure
docker compose up -d

# 4. Verify health status
docker compose ps
```

### Security Scanning

```bash
# Run vulnerability scan on all images
./scripts/security-scan.sh

# Generate compliance report
./scripts/compliance-report.sh
```

## 🔐 Security Features

### Container Hardening

- **Non-root users**: All containers run as non-privileged users
- **Read-only filesystems**: Containers use read-only root filesystems
- **Capability dropping**: All Linux capabilities dropped, only necessary ones added
- **No privilege escalation**: `no-new-privileges` security option enabled
- **Resource limits**: CPU and memory limits enforced

### Network Security

- **Network segmentation**: Internal, external, and monitoring networks isolated
- **TLS everywhere**: All inter-service communication encrypted
- **WAF integration**: NGINX ModSecurity for web application firewall

### Data Protection

- **Encryption at rest**: PostgreSQL and Redis data encrypted
- **Encryption in transit**: TLS 1.3 for all communications
- **Secret management**: HashiCorp Vault for centralized secrets
- **Key rotation**: Automated key rotation policies

### Audit & Logging

- **Comprehensive logging**: All access and changes logged
- **Tamper-proof storage**: Immutable audit log archives
- **7-year retention**: HIPAA-compliant retention policy
- **Real-time alerting**: Security event notifications

## 📁 Project Structure

```
soc/
├── docker-compose.yml          # Main orchestration file
├── services/
│   ├── api/                    # Secure API service
│   │   ├── Dockerfile
│   │   └── src/
│   ├── nginx/                  # Reverse proxy + WAF
│   │   ├── Dockerfile
│   │   └── conf.d/
│   ├── postgres/               # Encrypted database
│   │   ├── Dockerfile
│   │   └── init/
│   ├── redis/                  # Encrypted cache
│   │   └── Dockerfile
│   ├── audit-collector/        # Log aggregation
│   │   └── Dockerfile
│   └── vault/                  # Secrets management
│       └── config/
├── policies/                   # Compliance policies
│   ├── hipaa/
│   ├── soc2/
│   └── pci-dss/
├── scripts/                    # Automation scripts
├── certs/                      # TLS certificates
└── secrets/                    # Secret files (gitignored)
```

## 📜 Compliance Policies

### HIPAA Requirements

| Control | Implementation |
|---------|----------------|
| Access Control (§164.312(a)) | Role-based access, MFA, session management |
| Audit Controls (§164.312(b)) | Comprehensive audit logging, 7-year retention |
| Integrity (§164.312(c)) | Data integrity verification, checksums |
| Transmission Security (§164.312(e)) | TLS 1.3, certificate pinning |
| Encryption (§164.312(a)(2)(iv)) | AES-256 encryption at rest |

### SOC 2 Trust Service Criteria

| Criteria | Implementation |
|----------|----------------|
| Security (CC) | Firewalls, IDS, access controls, encryption |
| Availability (A) | High availability, disaster recovery, monitoring |
| Confidentiality (C) | Data classification, encryption, access logging |
| Processing Integrity (PI) | Input validation, error handling, monitoring |
| Privacy (P) | Consent management, data subject rights |

## 🧪 Testing Compliance

```bash
# Run compliance tests
docker compose --profile testing up compliance-tests

# Generate SOC 2 evidence report
./scripts/generate-soc2-evidence.sh

# Verify HIPAA controls
./scripts/verify-hipaa-controls.sh
```

## 📊 Monitoring & Alerting

The infrastructure includes built-in monitoring for:

- Container health and resource usage
- Security events and anomalies
- Compliance policy violations
- Access patterns and authentication failures

## 🔄 Backup & Recovery

```bash
# Create encrypted backup
./scripts/backup.sh

# Restore from backup
./scripts/restore.sh --timestamp 2024-01-15T10:30:00Z
```

## 📝 License

MIT License - See [LICENSE](LICENSE) for details.

## 🤝 Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) for security-focused contribution guidelines.

