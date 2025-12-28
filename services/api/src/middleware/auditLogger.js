/**
 * ══════════════════════════════════════════════════════════════════════════════
 * AUDIT LOGGER MIDDLEWARE
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * HIPAA § 164.312(b) - Audit Controls
 * SOC 2 CC7.2 - Security Monitoring
 * 
 * This middleware provides comprehensive audit logging for:
 * - All API access events
 * - Authentication attempts
 * - Data access and modifications
 * - Security events and anomalies
 * 
 * Logs are tamper-evident and retained for 7 years (HIPAA requirement)
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import fs from 'fs';
import { createHash, createHmac } from 'crypto';

// Audit event types for compliance categorization
export const AuditEventType = {
  // Authentication events
  AUTH_LOGIN_SUCCESS: 'AUTH_LOGIN_SUCCESS',
  AUTH_LOGIN_FAILURE: 'AUTH_LOGIN_FAILURE',
  AUTH_LOGOUT: 'AUTH_LOGOUT',
  AUTH_TOKEN_REFRESH: 'AUTH_TOKEN_REFRESH',
  AUTH_PASSWORD_CHANGE: 'AUTH_PASSWORD_CHANGE',
  AUTH_MFA_ENABLED: 'AUTH_MFA_ENABLED',
  AUTH_MFA_DISABLED: 'AUTH_MFA_DISABLED',
  
  // Access events
  ACCESS_GRANTED: 'ACCESS_GRANTED',
  ACCESS_DENIED: 'ACCESS_DENIED',
  ACCESS_ELEVATED: 'ACCESS_ELEVATED',
  
  // Data events (PHI/PII access for HIPAA)
  DATA_READ: 'DATA_READ',
  DATA_CREATE: 'DATA_CREATE',
  DATA_UPDATE: 'DATA_UPDATE',
  DATA_DELETE: 'DATA_DELETE',
  DATA_EXPORT: 'DATA_EXPORT',
  DATA_SHARE: 'DATA_SHARE',
  
  // Security events
  SECURITY_VIOLATION: 'SECURITY_VIOLATION',
  SECURITY_RATE_LIMIT: 'SECURITY_RATE_LIMIT',
  SECURITY_SUSPICIOUS: 'SECURITY_SUSPICIOUS',
  
  // System events
  SYSTEM_STARTUP: 'SYSTEM_STARTUP',
  SYSTEM_SHUTDOWN: 'SYSTEM_SHUTDOWN',
  SYSTEM_CONFIG_CHANGE: 'SYSTEM_CONFIG_CHANGE',
  
  // API events
  API_REQUEST: 'API_REQUEST',
  API_RESPONSE: 'API_RESPONSE',
  API_ERROR: 'API_ERROR'
};

// Data sensitivity levels
export const DataSensitivity = {
  PUBLIC: 'PUBLIC',
  INTERNAL: 'INTERNAL',
  CONFIDENTIAL: 'CONFIDENTIAL',
  PHI: 'PHI',              // Protected Health Information (HIPAA)
  PII: 'PII',              // Personally Identifiable Information
  PCI: 'PCI'               // Payment Card Industry data
};

class AuditLoggerClass {
  constructor() {
    this.logPath = process.env.AUDIT_LOG_PATH || '/var/log/audit';
    this.previousHash = null;
    this.sequenceNumber = 0;
    this.hmacKey = process.env.AUDIT_HMAC_KEY || 'default-development-key';
    
    // Ensure log directory exists
    this.initializeLogDirectory();
  }

  initializeLogDirectory() {
    try {
      if (!fs.existsSync(this.logPath)) {
        fs.mkdirSync(this.logPath, { recursive: true, mode: 0o750 });
      }
    } catch (error) {
      console.error('Failed to create audit log directory:', error);
    }
  }

  /**
   * Generate tamper-evident hash chain
   * Each log entry includes hash of previous entry
   */
  generateChainedHash(entry) {
    const entryString = JSON.stringify(entry);
    const chainData = `${this.previousHash || 'GENESIS'}:${entryString}`;
    const hash = createHmac('sha256', this.hmacKey)
      .update(chainData)
      .digest('hex');
    this.previousHash = hash;
    return hash;
  }

  /**
   * Create structured audit log entry
   */
  createAuditEntry(options) {
    const {
      eventType,
      userId = null,
      sessionId = null,
      requestId,
      ipAddress,
      userAgent,
      resource,
      action,
      outcome,
      sensitivityLevel = DataSensitivity.INTERNAL,
      metadata = {},
      phiAccessed = false,
      piiFields = [],
      errorMessage = null
    } = options;

    this.sequenceNumber++;

    const entry = {
      // Event identification
      eventId: crypto.randomUUID(),
      sequenceNumber: this.sequenceNumber,
      timestamp: new Date().toISOString(),
      
      // Event classification
      eventType,
      sensitivityLevel,
      phiAccessed,
      
      // Actor information
      actor: {
        userId,
        sessionId,
        ipAddress,
        userAgent: this.sanitizeUserAgent(userAgent),
        geolocation: null // Could be added via IP lookup
      },
      
      // Request context
      request: {
        id: requestId,
        resource,
        action,
        piiFields: piiFields.length > 0 ? piiFields : undefined
      },
      
      // Outcome
      outcome: {
        status: outcome,
        errorMessage,
        duration: metadata.duration
      },
      
      // Additional metadata
      metadata: {
        ...metadata,
        environment: process.env.NODE_ENV,
        serviceVersion: process.env.VERSION || '1.0.0',
        hostname: process.env.HOSTNAME
      }
    };

    // Add integrity hash
    entry.integrityHash = this.generateChainedHash(entry);

    return entry;
  }

  /**
   * Sanitize user agent to prevent log injection
   */
  sanitizeUserAgent(userAgent) {
    if (!userAgent) return 'unknown';
    return userAgent
      .replace(/[\r\n]/g, '')
      .substring(0, 500);
  }

  /**
   * Write audit log entry
   */
  async log(entry) {
    const logEntry = typeof entry === 'string' 
      ? { message: entry, timestamp: new Date().toISOString() }
      : entry;

    // Console output for container logging
    console.log(JSON.stringify({
      level: 'audit',
      ...logEntry
    }));

    // File-based logging for compliance archival
    try {
      const datePrefix = new Date().toISOString().split('T')[0];
      const logFile = `${this.logPath}/audit-${datePrefix}.jsonl`;
      
      fs.appendFileSync(
        logFile, 
        JSON.stringify(logEntry) + '\n',
        { mode: 0o640 }
      );
    } catch (error) {
      console.error('Failed to write audit log:', error);
    }
  }

  /**
   * Express middleware for automatic request/response auditing
   */
  get middleware() {
    return async (req, res, next) => {
      const startTime = Date.now();
      
      // Capture original end function
      const originalEnd = res.end;
      
      res.end = (...args) => {
        const duration = Date.now() - startTime;
        
        // Create audit entry for the request
        const entry = this.createAuditEntry({
          eventType: res.statusCode >= 400 
            ? AuditEventType.API_ERROR 
            : AuditEventType.API_REQUEST,
          userId: req.user?.id,
          sessionId: req.session?.id,
          requestId: req.requestId,
          ipAddress: this.getClientIp(req),
          userAgent: req.headers['user-agent'],
          resource: req.originalUrl,
          action: req.method,
          outcome: res.statusCode < 400 ? 'SUCCESS' : 'FAILURE',
          sensitivityLevel: this.determineSensitivity(req.originalUrl),
          metadata: {
            duration,
            statusCode: res.statusCode,
            contentLength: res.get('Content-Length'),
            method: req.method,
            path: req.path,
            query: Object.keys(req.query).length > 0 ? '[REDACTED]' : undefined
          },
          phiAccessed: this.containsPhiRoute(req.originalUrl),
          errorMessage: res.statusCode >= 400 
            ? `HTTP ${res.statusCode}` 
            : null
        });

        // Log the entry
        this.log(entry);
        
        // Call original end
        return originalEnd.apply(res, args);
      };

      next();
    };
  }

  /**
   * Get real client IP address considering proxies
   */
  getClientIp(req) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      return forwarded.split(',')[0].trim();
    }
    return req.ip || req.connection?.remoteAddress || 'unknown';
  }

  /**
   * Determine data sensitivity level based on route
   */
  determineSensitivity(url) {
    const lowerUrl = url.toLowerCase();
    
    if (lowerUrl.includes('/patients') || 
        lowerUrl.includes('/medical') || 
        lowerUrl.includes('/health')) {
      return DataSensitivity.PHI;
    }
    
    if (lowerUrl.includes('/users') || 
        lowerUrl.includes('/profile') ||
        lowerUrl.includes('/personal')) {
      return DataSensitivity.PII;
    }
    
    if (lowerUrl.includes('/payment') || 
        lowerUrl.includes('/card') ||
        lowerUrl.includes('/billing')) {
      return DataSensitivity.PCI;
    }
    
    if (lowerUrl.includes('/admin') || 
        lowerUrl.includes('/config') ||
        lowerUrl.includes('/internal')) {
      return DataSensitivity.CONFIDENTIAL;
    }
    
    return DataSensitivity.INTERNAL;
  }

  /**
   * Check if route may contain PHI
   */
  containsPhiRoute(url) {
    const phiRoutes = ['/patients', '/medical', '/health', '/diagnosis', '/prescription'];
    return phiRoutes.some(route => url.toLowerCase().includes(route));
  }

  /**
   * Log authentication events specifically
   */
  async logAuthEvent(eventType, userId, success, metadata = {}) {
    const entry = this.createAuditEntry({
      eventType,
      userId,
      outcome: success ? 'SUCCESS' : 'FAILURE',
      sensitivityLevel: DataSensitivity.CONFIDENTIAL,
      metadata
    });
    
    await this.log(entry);
  }

  /**
   * Log data access events (for HIPAA PHI access tracking)
   */
  async logDataAccess(userId, resourceType, resourceId, action, metadata = {}) {
    const entry = this.createAuditEntry({
      eventType: AuditEventType[`DATA_${action.toUpperCase()}`] || AuditEventType.DATA_READ,
      userId,
      resource: `${resourceType}:${resourceId}`,
      action,
      outcome: 'SUCCESS',
      sensitivityLevel: DataSensitivity.PHI,
      phiAccessed: true,
      metadata
    });
    
    await this.log(entry);
  }

  /**
   * Log security violations
   */
  async logSecurityEvent(eventType, ipAddress, metadata = {}) {
    const entry = this.createAuditEntry({
      eventType,
      ipAddress,
      outcome: 'ALERT',
      sensitivityLevel: DataSensitivity.CONFIDENTIAL,
      metadata
    });
    
    await this.log(entry);
  }
}

export const AuditLogger = new AuditLoggerClass();

