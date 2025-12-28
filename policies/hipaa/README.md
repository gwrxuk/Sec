# HIPAA Compliance Policies

## Overview

This document outlines how the infrastructure meets HIPAA Security Rule requirements.

## Technical Safeguards (§ 164.312)

### Access Control (§ 164.312(a)(1))

| Requirement | Implementation |
|-------------|----------------|
| Unique User Identification | UUID-based user IDs, unique usernames |
| Emergency Access Procedure | Break-glass procedures documented |
| Automatic Logoff | Session timeout after 15 minutes |
| Encryption and Decryption | AES-256 encryption for PHI |

### Audit Controls (§ 164.312(b))

- All access to PHI is logged
- Audit logs are tamper-evident (hash chains)
- 7-year retention policy enforced
- Logs include: timestamp, user, action, resource, outcome

### Integrity (§ 164.312(c)(1))

- Data checksums for integrity verification
- Database constraints prevent invalid data
- Backup verification procedures

### Person or Entity Authentication (§ 164.312(d))

- Multi-factor authentication support
- Password complexity requirements (12+ chars, mixed case, symbols)
- Account lockout after 5 failed attempts
- Secure password hashing (bcrypt, cost 12)

### Transmission Security (§ 164.312(e)(1))

- TLS 1.2+ for all communications
- Certificate-based authentication available
- Strong cipher suites only
- HSTS enabled

## Administrative Safeguards

### Security Management Process (§ 164.308(a)(1))

- Regular risk assessments
- Security incident procedures
- Sanction policy for violations

### Workforce Security (§ 164.308(a)(3))

- Role-based access control
- Termination procedures
- Access authorization workflow

## Physical Safeguards

### Facility Access Controls (§ 164.310(a))

- Container isolation
- Network segmentation
- Resource limits

### Workstation and Device Security (§ 164.310(b,c))

- No persistent storage of PHI on endpoints
- Encrypted volumes
- Secure key management

## Implementation Evidence

### Encryption at Rest
- PostgreSQL: pgcrypto extension for field-level encryption
- Redis: TLS-encrypted connections
- Volumes: Support for encrypted Docker volumes

### Encryption in Transit
- All services communicate over TLS 1.2+
- Internal network is isolated
- External access through nginx with WAF

### Access Logging
Location: `/var/log/audit/`

Log format includes:
- Timestamp
- User ID
- Session ID
- IP Address
- Resource accessed
- Action performed
- Outcome (success/failure)
- Data sensitivity level

### Retention Policy
- Audit logs: 7 years (2555 days)
- Access logs: 1 year
- Automated archival with compression
- Integrity verification via checksums

## Compliance Verification

Run the compliance verification script:

```bash
./scripts/verify-hipaa-controls.sh
```

This will check:
1. Encryption is enabled
2. Audit logging is active
3. Access controls are configured
4. TLS is properly configured
5. Password policies are enforced

