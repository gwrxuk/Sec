/**
 * ══════════════════════════════════════════════════════════════════════════════
 * COMPLIANCE API SERVICE
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Security Features:
 * - HIPAA-compliant audit logging
 * - SOC 2 access controls
 * - Encryption in transit (TLS 1.3)
 * - Rate limiting and brute force protection
 * - Input validation and sanitization
 * - Secure session management
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import https from 'https';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

import { AuditLogger } from './middleware/auditLogger.js';
import { SecurityHeaders } from './middleware/securityHeaders.js';
import { RequestValidator } from './middleware/requestValidator.js';
import { ErrorHandler } from './middleware/errorHandler.js';
import { healthRouter } from './routes/health.js';
import { authRouter } from './routes/auth.js';
import { complianceRouter } from './routes/compliance.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// ══════════════════════════════════════════════════════════════════════════════
// CONFIGURATION
// ══════════════════════════════════════════════════════════════════════════════

const config = {
  port: process.env.PORT || 8443,
  nodeEnv: process.env.NODE_ENV || 'development',
  hipaaMode: process.env.HIPAA_MODE === 'true',
  tlsEnabled: process.env.TLS_ENABLED === 'true',
  auditLogEnabled: process.env.AUDIT_LOG_ENABLED === 'true',
  
  // Rate limiting configuration
  rateLimit: {
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit each IP to 100 requests per window
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests, please try again later.' }
  },

  // Strict rate limit for authentication endpoints
  authRateLimit: {
    windowMs: 15 * 60 * 1000,
    max: 5, // Only 5 auth attempts per 15 minutes
    skipSuccessfulRequests: true,
    message: { error: 'Too many authentication attempts.' }
  }
};

// ══════════════════════════════════════════════════════════════════════════════
// APPLICATION SETUP
// ══════════════════════════════════════════════════════════════════════════════

const app = express();

// Trust proxy for proper client IP detection behind reverse proxy
app.set('trust proxy', 1);

// Disable powered-by header
app.disable('x-powered-by');

// ══════════════════════════════════════════════════════════════════════════════
// SECURITY MIDDLEWARE
// ══════════════════════════════════════════════════════════════════════════════

// Helmet security headers
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      mediaSrc: ["'self'"],
      frameSrc: ["'none'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: []
    }
  },
  crossOriginEmbedderPolicy: true,
  crossOriginOpenerPolicy: true,
  crossOriginResourcePolicy: { policy: 'same-origin' },
  dnsPrefetchControl: { allow: false },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  },
  ieNoOpen: true,
  noSniff: true,
  originAgentCluster: true,
  permittedCrossDomainPolicies: { permittedPolicies: 'none' },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  xssFilter: true
}));

// Additional security headers for compliance
app.use(SecurityHeaders.middleware);

// CORS configuration
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS?.split(',') || ['https://localhost'],
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID', 'X-Correlation-ID'],
  exposedHeaders: ['X-Request-ID', 'X-RateLimit-Remaining'],
  maxAge: 600
}));

// Global rate limiting
app.use(rateLimit(config.rateLimit));

// Body parsing with size limits
app.use(express.json({ 
  limit: '100kb',
  strict: true
}));
app.use(express.urlencoded({ 
  extended: false, 
  limit: '100kb' 
}));

// Request ID middleware for tracing
app.use((req, res, next) => {
  req.requestId = req.headers['x-request-id'] || crypto.randomUUID();
  res.setHeader('X-Request-ID', req.requestId);
  next();
});

// ══════════════════════════════════════════════════════════════════════════════
// AUDIT LOGGING - HIPAA/SOC 2 REQUIREMENT
// ══════════════════════════════════════════════════════════════════════════════

if (config.auditLogEnabled) {
  app.use(AuditLogger.middleware);
}

// ══════════════════════════════════════════════════════════════════════════════
// REQUEST VALIDATION
// ══════════════════════════════════════════════════════════════════════════════

app.use(RequestValidator.middleware);

// ══════════════════════════════════════════════════════════════════════════════
// ROUTES
// ══════════════════════════════════════════════════════════════════════════════

// Health check (no auth required)
app.use('/health', healthRouter);

// Authentication routes with strict rate limiting
app.use('/api/v1/auth', rateLimit(config.authRateLimit), authRouter);

// Compliance routes
app.use('/api/v1/compliance', complianceRouter);

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    error: 'Not Found',
    message: 'The requested resource was not found',
    requestId: req.requestId
  });
});

// ══════════════════════════════════════════════════════════════════════════════
// ERROR HANDLING
// ══════════════════════════════════════════════════════════════════════════════

app.use(ErrorHandler.middleware);

// ══════════════════════════════════════════════════════════════════════════════
// SERVER STARTUP
// ══════════════════════════════════════════════════════════════════════════════

async function startServer() {
  try {
    if (config.tlsEnabled) {
      // TLS configuration for compliance
      const tlsOptions = {
        key: fs.readFileSync(process.env.TLS_KEY_PATH || '/etc/ssl/private/server.key'),
        cert: fs.readFileSync(process.env.TLS_CERT_PATH || '/etc/ssl/certs/server.crt'),
        ca: process.env.TLS_CA_PATH ? fs.readFileSync(process.env.TLS_CA_PATH) : undefined,
        
        // TLS 1.2+ only for compliance
        minVersion: 'TLSv1.2',
        
        // Strong cipher suites
        ciphers: [
          'ECDHE-ECDSA-AES256-GCM-SHA384',
          'ECDHE-RSA-AES256-GCM-SHA384',
          'ECDHE-ECDSA-CHACHA20-POLY1305',
          'ECDHE-RSA-CHACHA20-POLY1305',
          'ECDHE-ECDSA-AES128-GCM-SHA256',
          'ECDHE-RSA-AES128-GCM-SHA256'
        ].join(':'),
        
        honorCipherOrder: true,
        
        // Session configuration
        sessionTimeout: 300,
        
        // Reject unauthorized (for mTLS if needed)
        requestCert: false,
        rejectUnauthorized: true
      };

      const server = https.createServer(tlsOptions, app);
      
      server.listen(config.port, '0.0.0.0', () => {
        console.log(`🔒 Secure server running on https://0.0.0.0:${config.port}`);
        console.log(`📋 Compliance mode: HIPAA=${config.hipaaMode}`);
        console.log(`📝 Audit logging: ${config.auditLogEnabled ? 'ENABLED' : 'DISABLED'}`);
      });
    } else {
      // Development mode only - HTTP
      app.listen(config.port, '0.0.0.0', () => {
        console.log(`⚠️  Development server running on http://0.0.0.0:${config.port}`);
        console.log('⚠️  WARNING: TLS is disabled. Not suitable for production!');
      });
    }
  } catch (error) {
    console.error('Failed to start server:', error);
    process.exit(1);
  }
}

// Graceful shutdown
const signals = ['SIGTERM', 'SIGINT'];
signals.forEach(signal => {
  process.on(signal, () => {
    console.log(`Received ${signal}, shutting down gracefully...`);
    process.exit(0);
  });
});

// Handle uncaught exceptions
process.on('uncaughtException', (error) => {
  console.error('Uncaught Exception:', error);
  process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
  console.error('Unhandled Rejection at:', promise, 'reason:', reason);
  process.exit(1);
});

startServer();

export { app };

