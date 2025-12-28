/**
 * ══════════════════════════════════════════════════════════════════════════════
 * SECURITY HEADERS MIDDLEWARE
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Additional security headers beyond Helmet for compliance requirements
 * 
 * SOC 2 CC6.1 - Logical and Physical Access Controls
 * PCI-DSS 6.5 - Secure Development
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

class SecurityHeadersClass {
  get middleware() {
    return (req, res, next) => {
      // Prevent caching of sensitive data
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
      res.setHeader('Surrogate-Control', 'no-store');

      // Additional XSS protection
      res.setHeader('X-Content-Type-Options', 'nosniff');
      
      // Prevent clickjacking
      res.setHeader('X-Frame-Options', 'DENY');
      
      // Enable browser XSS filter
      res.setHeader('X-XSS-Protection', '1; mode=block');
      
      // Feature policy / Permissions policy
      res.setHeader('Permissions-Policy', 
        'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()');
      
      // Clear site data on logout
      if (req.path === '/api/v1/auth/logout') {
        res.setHeader('Clear-Site-Data', '"cache", "cookies", "storage"');
      }

      // Security compliance indicator
      res.setHeader('X-Security-Policy', 'HIPAA-SOC2-COMPLIANT');
      
      // Correlation ID for distributed tracing
      const correlationId = req.headers['x-correlation-id'] || req.requestId;
      res.setHeader('X-Correlation-ID', correlationId);

      next();
    };
  }
}

export const SecurityHeaders = new SecurityHeadersClass();

