# PCI-DSS Compliance Policies

## Overview

This document maps infrastructure controls to PCI-DSS v4.0 requirements.

**Note:** Full PCI-DSS compliance requires additional organizational controls beyond technical implementation.

## Requirements Mapping

### Requirement 1: Install and Maintain Network Security Controls

| Sub-Req | Implementation |
|---------|----------------|
| 1.2.1 | Network segmentation via Docker networks |
| 1.2.5 | Internal network isolation configured |
| 1.3.1 | Inbound traffic restricted to nginx |
| 1.4.1 | Firewall rules on host system |

### Requirement 2: Apply Secure Configurations

| Sub-Req | Implementation |
|---------|----------------|
| 2.2.1 | Hardened Docker images |
| 2.2.2 | Unnecessary services disabled |
| 2.2.4 | Security features enabled |
| 2.2.5 | Non-essential functionality removed |

### Requirement 3: Protect Stored Account Data

| Sub-Req | Implementation |
|---------|----------------|
| 3.4.1 | Strong encryption for stored data |
| 3.5.1 | Encryption key management |
| 3.6.1 | Key rotation procedures |

### Requirement 4: Protect Cardholder Data with Strong Cryptography

| Sub-Req | Implementation |
|---------|----------------|
| 4.2.1 | TLS 1.2+ for all transmissions |
| 4.2.1.1 | Strong cipher suites configured |

### Requirement 5: Protect Systems from Malicious Software

| Sub-Req | Implementation |
|---------|----------------|
| 5.2.1 | Container vulnerability scanning |
| 5.3.1 | Regular security updates |

### Requirement 6: Develop and Maintain Secure Systems

| Sub-Req | Implementation |
|---------|----------------|
| 6.2.1 | Security in development lifecycle |
| 6.2.4 | Code review practices |
| 6.3.1 | Vulnerability identification |
| 6.4.1 | WAF protection (nginx ModSecurity) |
| 6.5.1 | Injection attack prevention |
| 6.5.2 | Buffer overflow prevention |
| 6.5.3 | Cryptography implementation |
| 6.5.4 | Insecure communications prevented |
| 6.5.5 | Error handling secure |
| 6.5.6 | Vulnerabilities identified and patched |
| 6.5.10 | Authentication bypass prevented |

### Requirement 7: Restrict Access to System Components

| Sub-Req | Implementation |
|---------|----------------|
| 7.2.1 | Access control system implemented |
| 7.2.2 | Privilege assignment documented |
| 7.2.3 | Access rights reviewed |

### Requirement 8: Identify Users and Authenticate Access

| Sub-Req | Implementation |
|---------|----------------|
| 8.2.1 | Unique user IDs assigned |
| 8.3.1 | Strong authentication for access |
| 8.3.4 | Account lockout after failed attempts |
| 8.3.6 | Password complexity enforced |
| 8.3.9 | Password change requirements |

### Requirement 9: Restrict Physical Access

| Sub-Req | Implementation |
|---------|----------------|
| 9.4.1 | Media protection (encrypted volumes) |

### Requirement 10: Log and Monitor All Access

| Sub-Req | Implementation |
|---------|----------------|
| 10.2.1 | Audit trail enabled |
| 10.2.1.1 | User access logged |
| 10.2.1.2 | Admin actions logged |
| 10.2.1.3 | Access to audit trails logged |
| 10.2.1.4 | Invalid access attempts logged |
| 10.2.1.5 | Authentication events logged |
| 10.2.1.6 | Audit log modifications logged |
| 10.2.1.7 | Object creation/deletion logged |
| 10.3.1 | Audit records contain required details |
| 10.4.1 | Audit logs reviewed |
| 10.5.1 | Audit trail retention (1 year) |

### Requirement 11: Test Security of Systems and Networks

| Sub-Req | Implementation |
|---------|----------------|
| 11.3.1 | Vulnerability scanning |
| 11.3.2 | Internal vulnerability scans |

### Requirement 12: Support Information Security

| Sub-Req | Implementation |
|---------|----------------|
| 12.1.1 | Security policy documented |
| 12.3.1 | Risk assessment performed |

## Scope Reduction

The following measures reduce PCI-DSS scope:

1. **Network Segmentation**
   - Cardholder data environment isolated
   - Internal network not accessible from external

2. **Tokenization**
   - Consider tokenization for stored card data
   - Reduces scope of PCI-DSS requirements

3. **Third-Party Processing**
   - Offload payment processing to PCI-compliant providers
   - Reduces direct PCI-DSS obligations

## Self-Assessment Questionnaire

For SAQ eligibility determination:
- SAQ A: Card-not-present, fully outsourced
- SAQ A-EP: E-commerce with redirect
- SAQ B: Imprint machines or dial-out terminals
- SAQ C: Payment application systems
- SAQ D: All others

## Compliance Evidence

Evidence collected for PCI-DSS compliance:

```bash
./scripts/generate-pci-evidence.sh
```

This generates:
- Network diagrams
- Access control lists
- Encryption configurations
- Vulnerability scan results
- Audit log samples

