/**
 * ══════════════════════════════════════════════════════════════════════════════
 * REQUEST VALIDATOR MIDDLEWARE
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Input validation and sanitization for security compliance
 * 
 * OWASP Top 10 A03:2021 - Injection Prevention
 * PCI-DSS 6.5.1 - Injection Flaws
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

class RequestValidatorClass {
  constructor() {
    // Patterns that may indicate injection attempts
    this.dangerousPatterns = [
      /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
      /javascript:/gi,
      /on\w+\s*=/gi,
      /data:text\/html/gi,
      /\beval\s*\(/gi,
      /\bunion\s+select\b/gi,
      /\bor\s+1\s*=\s*1/gi,
      /\bdrop\s+table\b/gi,
      /\binsert\s+into\b/gi,
      /\bdelete\s+from\b/gi,
      /--/g,
      /\/\*.*\*\//g,
      /\bexec\s*\(/gi,
      /\bexecute\s*\(/gi
    ];

    // Allowed content types
    this.allowedContentTypes = [
      'application/json',
      'application/x-www-form-urlencoded',
      'multipart/form-data'
    ];
  }

  get middleware() {
    return (req, res, next) => {
      // Validate HTTP method
      const allowedMethods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'];
      if (!allowedMethods.includes(req.method)) {
        return res.status(405).json({
          error: 'Method Not Allowed',
          requestId: req.requestId
        });
      }

      // Validate content type for requests with body
      if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
        const contentType = req.headers['content-type']?.split(';')[0];
        if (contentType && !this.allowedContentTypes.includes(contentType)) {
          return res.status(415).json({
            error: 'Unsupported Media Type',
            requestId: req.requestId
          });
        }
      }

      // Validate request body for injection patterns
      if (req.body && Object.keys(req.body).length > 0) {
        const validationResult = this.validateObject(req.body);
        if (!validationResult.valid) {
          return res.status(400).json({
            error: 'Bad Request',
            message: 'Request contains potentially dangerous content',
            requestId: req.requestId
          });
        }
        // Sanitize the body
        req.body = validationResult.sanitized;
      }

      // Validate query parameters
      if (Object.keys(req.query).length > 0) {
        const validationResult = this.validateObject(req.query);
        if (!validationResult.valid) {
          return res.status(400).json({
            error: 'Bad Request',
            message: 'Query parameters contain potentially dangerous content',
            requestId: req.requestId
          });
        }
        req.query = validationResult.sanitized;
      }

      // Validate URL path
      if (this.containsDangerousPatterns(decodeURIComponent(req.path))) {
        return res.status(400).json({
          error: 'Bad Request',
          message: 'Invalid request path',
          requestId: req.requestId
        });
      }

      next();
    };
  }

  /**
   * Validate and sanitize an object recursively
   */
  validateObject(obj, depth = 0) {
    // Prevent deep recursion attacks
    if (depth > 10) {
      return { valid: false, sanitized: null };
    }

    if (obj === null || obj === undefined) {
      return { valid: true, sanitized: obj };
    }

    if (Array.isArray(obj)) {
      const sanitized = [];
      for (const item of obj) {
        const result = this.validateObject(item, depth + 1);
        if (!result.valid) {
          return { valid: false, sanitized: null };
        }
        sanitized.push(result.sanitized);
      }
      return { valid: true, sanitized };
    }

    if (typeof obj === 'object') {
      const sanitized = {};
      for (const [key, value] of Object.entries(obj)) {
        // Validate key
        if (this.containsDangerousPatterns(key)) {
          return { valid: false, sanitized: null };
        }
        
        const result = this.validateObject(value, depth + 1);
        if (!result.valid) {
          return { valid: false, sanitized: null };
        }
        sanitized[this.sanitizeString(key)] = result.sanitized;
      }
      return { valid: true, sanitized };
    }

    if (typeof obj === 'string') {
      if (this.containsDangerousPatterns(obj)) {
        return { valid: false, sanitized: null };
      }
      return { valid: true, sanitized: this.sanitizeString(obj) };
    }

    // Numbers, booleans, etc. are safe
    return { valid: true, sanitized: obj };
  }

  /**
   * Check if string contains dangerous patterns
   */
  containsDangerousPatterns(str) {
    if (typeof str !== 'string') return false;
    
    return this.dangerousPatterns.some(pattern => pattern.test(str));
  }

  /**
   * Sanitize a string value
   */
  sanitizeString(str) {
    if (typeof str !== 'string') return str;
    
    return str
      .replace(/[<>]/g, '') // Remove angle brackets
      .replace(/[\x00-\x1F\x7F]/g, '') // Remove control characters
      .trim();
  }
}

export const RequestValidator = new RequestValidatorClass();

