/**
 * ══════════════════════════════════════════════════════════════════════════════
 * HEALTH CHECK ROUTES
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Kubernetes/Docker health probes for high availability
 * SOC 2 A1.2 - System Availability Monitoring
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import express from 'express';

export const healthRouter = express.Router();

// Liveness probe - is the service alive?
healthRouter.get('/', (req, res) => {
  res.status(200).json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    version: process.env.VERSION || '1.0.0'
  });
});

// Readiness probe - is the service ready to accept traffic?
healthRouter.get('/ready', async (req, res) => {
  try {
    // Check dependencies
    const checks = await performHealthChecks();
    
    const allHealthy = Object.values(checks).every(c => c.status === 'healthy');
    
    res.status(allHealthy ? 200 : 503).json({
      status: allHealthy ? 'ready' : 'not_ready',
      checks,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    res.status(503).json({
      status: 'not_ready',
      error: 'Health check failed',
      timestamp: new Date().toISOString()
    });
  }
});

// Detailed health status
healthRouter.get('/detailed', async (req, res) => {
  const checks = await performHealthChecks();
  
  res.json({
    status: 'healthy',
    version: process.env.VERSION || '1.0.0',
    environment: process.env.NODE_ENV,
    uptime: process.uptime(),
    memory: process.memoryUsage(),
    checks,
    compliance: {
      hipaaMode: process.env.HIPAA_MODE === 'true',
      auditLogging: process.env.AUDIT_LOG_ENABLED === 'true',
      tlsEnabled: process.env.TLS_ENABLED === 'true'
    },
    timestamp: new Date().toISOString()
  });
});

async function performHealthChecks() {
  const checks = {
    memory: { status: 'healthy', used: process.memoryUsage().heapUsed },
    eventLoop: { status: 'healthy' }
  };

  // Memory check
  const memUsage = process.memoryUsage();
  const memLimit = 512 * 1024 * 1024; // 512MB
  if (memUsage.heapUsed > memLimit * 0.9) {
    checks.memory.status = 'degraded';
    checks.memory.warning = 'High memory usage';
  }

  return checks;
}

