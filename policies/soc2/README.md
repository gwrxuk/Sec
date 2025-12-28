# SOC 2 Compliance Policies

## Overview

This document maps the infrastructure controls to SOC 2 Trust Service Criteria.

## Trust Service Criteria

### Security (Common Criteria)

#### CC1 - Control Environment

| Control | Implementation |
|---------|----------------|
| CC1.1 | Security policies documented in `/policies/` |
| CC1.2 | Security roles defined (admin, auditor, user) |
| CC1.3 | Security training requirements documented |

#### CC2 - Communication and Information

| Control | Implementation |
|---------|----------------|
| CC2.1 | System boundaries defined in docker-compose.yml |
| CC2.2 | Security commitments in README.md |
| CC2.3 | Internal communication via secure channels |

#### CC3 - Risk Assessment

| Control | Implementation |
|---------|----------------|
| CC3.1 | Risk assessment in `/reports/` |
| CC3.2 | Regular vulnerability scanning |
| CC3.3 | Threat modeling documented |

#### CC4 - Monitoring Activities

| Control | Implementation |
|---------|----------------|
| CC4.1 | Health checks on all services |
| CC4.2 | Audit logging enabled |
| CC4.3 | Security event alerting |

#### CC5 - Control Activities

| Control | Implementation |
|---------|----------------|
| CC5.1 | Automated security controls |
| CC5.2 | Separation of duties via RBAC |
| CC5.3 | Change management procedures |

#### CC6 - Logical and Physical Access Controls

| Control | Implementation |
|---------|----------------|
| CC6.1 | Authentication required for all access |
| CC6.2 | Network segmentation (internal/external) |
| CC6.3 | Encryption of data at rest and in transit |
| CC6.4 | Access provisioning procedures |
| CC6.5 | Access revocation procedures |
| CC6.6 | System component authentication (TLS certs) |
| CC6.7 | Malicious software prevention |
| CC6.8 | System input validation |

#### CC7 - System Operations

| Control | Implementation |
|---------|----------------|
| CC7.1 | Vulnerability management (Trivy scanning) |
| CC7.2 | Security monitoring (audit logs) |
| CC7.3 | Incident response procedures |
| CC7.4 | Business continuity planning |
| CC7.5 | Recovery procedures |

#### CC8 - Change Management

| Control | Implementation |
|---------|----------------|
| CC8.1 | Change authorization workflow |
| CC8.2 | Testing before deployment |
| CC8.3 | Configuration management |

#### CC9 - Risk Mitigation

| Control | Implementation |
|---------|----------------|
| CC9.1 | Business process controls |
| CC9.2 | Vendor risk management |

### Availability (A Criteria)

| Control | Implementation |
|---------|----------------|
| A1.1 | System capacity monitoring |
| A1.2 | Backup and recovery procedures |
| A1.3 | Disaster recovery plan |

### Confidentiality (C Criteria)

| Control | Implementation |
|---------|----------------|
| C1.1 | Data classification scheme |
| C1.2 | Confidential data protection |

### Processing Integrity (PI Criteria)

| Control | Implementation |
|---------|----------------|
| PI1.1 | Input validation |
| PI1.2 | Processing completeness |
| PI1.3 | Output review |

### Privacy (P Criteria)

| Control | Implementation |
|---------|----------------|
| P1.0 | Privacy notice provided |
| P2.0 | Consent management |
| P3.0 | Collection limited to stated purposes |
| P4.0 | Use/retention/disposal controls |
| P5.0 | Access by data subjects |
| P6.0 | Disclosure to third parties |
| P7.0 | Quality assurance |
| P8.0 | Monitoring and enforcement |

## Evidence Collection

### Automated Evidence

The following evidence is automatically collected:

1. **Audit Logs** (`/var/log/audit/`)
   - Access events
   - Data modifications
   - Security events

2. **Scan Reports** (`/reports/`)
   - Vulnerability scans
   - Configuration audits
   - Compliance checks

3. **System Metrics**
   - Health check results
   - Resource utilization
   - Error rates

### Manual Evidence

The following requires manual collection:

1. Security training records
2. Access review documentation
3. Change approval records
4. Incident reports

## Compliance Verification

Run SOC 2 evidence generation:

```bash
./scripts/generate-soc2-evidence.sh
```

This generates a report suitable for SOC 2 Type II audit evidence.

