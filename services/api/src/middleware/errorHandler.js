/**
 * ══════════════════════════════════════════════════════════════════════════════
 * ERROR HANDLER MIDDLEWARE
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Centralized error handling with security-conscious responses
 * - Prevents information leakage
 * - Logs errors for audit trail
 * - Provides consistent error format
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import { AuditLogger, AuditEventType } from './auditLogger.js';

class ErrorHandlerClass {
  get middleware() {
    return (err, req, res, next) => {
      // Log the error internally (full details)
      console.error('Error occurred:', {
        requestId: req.requestId,
        error: err.message,
        stack: err.stack,
        path: req.path,
        method: req.method
      });

      // Log to audit system
      AuditLogger.log({
        eventType: AuditEventType.API_ERROR,
        requestId: req.requestId,
        userId: req.user?.id,
        resource: req.path,
        action: req.method,
        outcome: 'ERROR',
        metadata: {
          errorType: err.name,
          errorCode: err.code,
          // Don't log full error message externally
          statusCode: err.statusCode || 500
        }
      });

      // Determine status code
      const statusCode = err.statusCode || err.status || 500;

      // Security: Don't expose internal error details in production
      const isProduction = process.env.NODE_ENV === 'production';
      
      // Prepare client-safe error response
      const errorResponse = {
        error: this.getErrorType(statusCode),
        message: isProduction 
          ? this.getSafeErrorMessage(statusCode, err) 
          : err.message,
        requestId: req.requestId,
        timestamp: new Date().toISOString()
      };

      // Add validation errors if present
      if (err.errors && Array.isArray(err.errors)) {
        errorResponse.details = err.errors.map(e => ({
          field: e.param,
          message: e.msg
        }));
      }

      res.status(statusCode).json(errorResponse);
    };
  }

  /**
   * Get error type string based on status code
   */
  getErrorType(statusCode) {
    const errorTypes = {
      400: 'Bad Request',
      401: 'Unauthorized',
      403: 'Forbidden',
      404: 'Not Found',
      405: 'Method Not Allowed',
      409: 'Conflict',
      415: 'Unsupported Media Type',
      422: 'Unprocessable Entity',
      429: 'Too Many Requests',
      500: 'Internal Server Error',
      502: 'Bad Gateway',
      503: 'Service Unavailable',
      504: 'Gateway Timeout'
    };

    return errorTypes[statusCode] || 'Error';
  }

  /**
   * Get safe error message for production
   * Prevents information leakage
   */
  getSafeErrorMessage(statusCode, err) {
    // Allow certain safe error messages
    const safeMessages = {
      400: 'The request was invalid or malformed',
      401: 'Authentication is required to access this resource',
      403: 'You do not have permission to access this resource',
      404: 'The requested resource was not found',
      405: 'The HTTP method is not allowed for this resource',
      409: 'The request conflicts with the current state of the resource',
      415: 'The content type is not supported',
      422: 'The request was well-formed but contains invalid data',
      429: 'Too many requests. Please try again later',
      500: 'An unexpected error occurred. Please try again later',
      502: 'The server received an invalid response from an upstream server',
      503: 'The service is temporarily unavailable',
      504: 'The server did not receive a timely response'
    };

    // Use custom message for validation errors
    if (err.isValidationError && err.message) {
      return err.message;
    }

    return safeMessages[statusCode] || 'An error occurred';
  }
}

export const ErrorHandler = new ErrorHandlerClass();

