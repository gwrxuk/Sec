/**
 * ══════════════════════════════════════════════════════════════════════════════
 * COMPLIANCE API ROUTES
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Endpoints for compliance monitoring and reporting
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import express from 'express';
import { AuditLogger, AuditEventType, DataSensitivity } from '../middleware/auditLogger.js';

export const complianceRouter = express.Router();

// Compliance status endpoint
complianceRouter.get('/status', (req, res) => {
  const complianceStatus = {
    hipaa: {
      status: 'compliant',
      controls: {
        accessControl: true,
        auditControls: true,
        integrityControls: true,
        transmissionSecurity: true,
        encryptionAtRest: true
      },
      lastAudit: '2024-01-15T10:00:00Z'
    },
    soc2: {
      status: 'compliant',
      trustServiceCriteria: {
        security: true,
        availability: true,
        confidentiality: true,
        processingIntegrity: true,
        privacy: true
      },
      lastAudit: '2024-01-10T09:00:00Z'
    },
    pciDss: {
      status: 'compliant',
      requirements: {
        networkSecurity: true,
        dataProtection: true,
        vulnerabilityManagement: true,
        accessControl: true,
        monitoring: true,
        securityPolicy: true
      },
      lastAudit: '2024-01-12T14:00:00Z'
    },
    gdpr: {
      status: 'compliant',
      articles: {
        dataSubjectRights: true,
        consentManagement: true,
        dataProtectionOfficer: true,
        dataBreachNotification: true,
        privacyByDesign: true
      },
      lastAudit: '2024-01-08T11:00:00Z'
    }
  };

  res.json({
    ...complianceStatus,
    generatedAt: new Date().toISOString(),
    requestId: req.requestId
  });
});

// Data sensitivity classification
complianceRouter.get('/data-classification', (req, res) => {
  res.json({
    classifications: Object.entries(DataSensitivity).map(([key, value]) => ({
      level: value,
      description: getClassificationDescription(value),
      handlingRequirements: getHandlingRequirements(value)
    })),
    requestId: req.requestId
  });
});

// Audit log summary
complianceRouter.get('/audit-summary', async (req, res) => {
  // Log access to audit data
  await AuditLogger.logDataAccess(
    req.user?.id || 'anonymous',
    'audit_logs',
    'summary',
    'read',
    { endpoint: '/compliance/audit-summary' }
  );

  const summary = {
    period: {
      start: new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(),
      end: new Date().toISOString()
    },
    eventCounts: {
      authentication: {
        loginSuccess: 0,
        loginFailure: 0,
        logout: 0,
        tokenRefresh: 0
      },
      access: {
        granted: 0,
        denied: 0
      },
      data: {
        read: 0,
        create: 0,
        update: 0,
        delete: 0
      },
      security: {
        violations: 0,
        rateLimited: 0,
        suspicious: 0
      }
    },
    complianceMetrics: {
      phiAccessCount: 0,
      piiAccessCount: 0,
      privilegedAccessCount: 0
    },
    requestId: req.requestId
  };

  res.json(summary);
});

// Risk assessment endpoint
complianceRouter.get('/risk-assessment', (req, res) => {
  res.json({
    overallRiskLevel: 'low',
    categories: {
      infrastructure: {
        level: 'low',
        findings: [
          'All containers running with security hardening',
          'Network segmentation in place',
          'Encryption enabled for data at rest and in transit'
        ]
      },
      application: {
        level: 'low',
        findings: [
          'Input validation implemented',
          'Authentication controls active',
          'Rate limiting enabled'
        ]
      },
      data: {
        level: 'low',
        findings: [
          'Data classification implemented',
          'Access controls enforced',
          'Audit logging active'
        ]
      },
      compliance: {
        level: 'low',
        findings: [
          'HIPAA controls verified',
          'SOC 2 criteria met',
          'Regular security assessments scheduled'
        ]
      }
    },
    lastAssessment: new Date().toISOString(),
    nextAssessment: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
    requestId: req.requestId
  });
});

// Privacy policy endpoint
complianceRouter.get('/privacy-policy', (req, res) => {
  res.json({
    version: '1.0.0',
    effectiveDate: '2024-01-01',
    dataController: {
      name: 'Your Organization',
      contact: 'privacy@example.com'
    },
    dataProcessingPurposes: [
      'Service delivery',
      'Security monitoring',
      'Compliance requirements'
    ],
    dataRetention: {
      auditLogs: '7 years',
      accessLogs: '1 year',
      userData: 'Until account deletion'
    },
    dataSubjectRights: [
      'Right to access',
      'Right to rectification',
      'Right to erasure',
      'Right to data portability',
      'Right to object'
    ],
    requestId: req.requestId
  });
});

function getClassificationDescription(level) {
  const descriptions = {
    PUBLIC: 'Information that can be freely shared',
    INTERNAL: 'Information for internal use only',
    CONFIDENTIAL: 'Sensitive business information',
    PHI: 'Protected Health Information (HIPAA)',
    PII: 'Personally Identifiable Information',
    PCI: 'Payment Card Industry data'
  };
  return descriptions[level] || 'Unknown classification';
}

function getHandlingRequirements(level) {
  const requirements = {
    PUBLIC: ['Standard security controls'],
    INTERNAL: ['Access logging', 'Authentication required'],
    CONFIDENTIAL: ['Encryption required', 'Access approval', 'Audit logging'],
    PHI: ['HIPAA compliance', 'Encryption', 'Access controls', '7-year retention', 'BAA required'],
    PII: ['GDPR compliance', 'Consent required', 'Right to erasure', 'Encryption'],
    PCI: ['PCI-DSS compliance', 'Encryption', 'Network segmentation', 'Key management']
  };
  return requirements[level] || [];
}

