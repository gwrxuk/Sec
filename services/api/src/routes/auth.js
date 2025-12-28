/**
 * ══════════════════════════════════════════════════════════════════════════════
 * AUTHENTICATION ROUTES
 * ══════════════════════════════════════════════════════════════════════════════
 * 
 * Secure authentication with compliance features:
 * - HIPAA § 164.312(d) - Person or Entity Authentication
 * - SOC 2 CC6.1 - Logical Access Controls
 * - PCI-DSS 8 - Identify Users and Authenticate Access
 * 
 * Features:
 * - Password hashing with bcrypt
 * - JWT with short expiration
 * - Session management
 * - Brute force protection (via rate limiting middleware)
 * - Audit logging of all auth events
 * 
 * ══════════════════════════════════════════════════════════════════════════════
 */

import express from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { AuditLogger, AuditEventType } from '../middleware/auditLogger.js';

export const authRouter = express.Router();

// In-memory user store (replace with database in production)
const users = new Map();

// Password complexity requirements (NIST 800-63B compliant)
const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/;

// JWT configuration
const JWT_SECRET = process.env.JWT_SECRET || 'development-secret-change-in-production';
const JWT_EXPIRY = '15m'; // Short-lived tokens for security
const REFRESH_TOKEN_EXPIRY = '7d';

/**
 * POST /register - Create new user account
 */
authRouter.post('/register', async (req, res) => {
  try {
    const { username, password, email } = req.body;

    // Validate input
    if (!username || !password || !email) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Username, password, and email are required',
        requestId: req.requestId
      });
    }

    // Validate password complexity
    if (password.length < PASSWORD_MIN_LENGTH) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Password must be at least ${PASSWORD_MIN_LENGTH} characters`,
        requestId: req.requestId
      });
    }

    if (!PASSWORD_REGEX.test(password)) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Password must contain uppercase, lowercase, number, and special character',
        requestId: req.requestId
      });
    }

    // Check if user exists
    if (users.has(username)) {
      // Don't reveal that user exists (security)
      await AuditLogger.logAuthEvent(
        AuditEventType.AUTH_LOGIN_FAILURE,
        null,
        false,
        { reason: 'duplicate_username', username: '[REDACTED]' }
      );

      return res.status(400).json({
        error: 'Bad Request',
        message: 'Unable to create account',
        requestId: req.requestId
      });
    }

    // Hash password with bcrypt (cost factor 12)
    const hashedPassword = await bcrypt.hash(password, 12);

    // Create user
    const userId = crypto.randomUUID();
    users.set(username, {
      id: userId,
      username,
      email,
      password: hashedPassword,
      createdAt: new Date().toISOString(),
      mfaEnabled: false,
      lastLogin: null,
      failedAttempts: 0,
      lockedUntil: null
    });

    // Audit log
    await AuditLogger.logAuthEvent(
      AuditEventType.AUTH_LOGIN_SUCCESS,
      userId,
      true,
      { action: 'registration' }
    );

    res.status(201).json({
      message: 'Account created successfully',
      userId,
      requestId: req.requestId
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Unable to create account',
      requestId: req.requestId
    });
  }
});

/**
 * POST /login - Authenticate user
 */
authRouter.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const clientIp = req.ip;

    // Validate input
    if (!username || !password) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Username and password are required',
        requestId: req.requestId
      });
    }

    // Get user
    const user = users.get(username);

    // Check if account is locked
    if (user?.lockedUntil && new Date(user.lockedUntil) > new Date()) {
      await AuditLogger.logAuthEvent(
        AuditEventType.AUTH_LOGIN_FAILURE,
        user.id,
        false,
        { reason: 'account_locked', ip: clientIp }
      );

      return res.status(423).json({
        error: 'Account Locked',
        message: 'Account is temporarily locked. Please try again later.',
        requestId: req.requestId
      });
    }

    // Verify credentials
    if (!user) {
      // Timing-safe comparison: still hash to prevent timing attacks
      await bcrypt.hash(password, 12);
      
      await AuditLogger.logAuthEvent(
        AuditEventType.AUTH_LOGIN_FAILURE,
        null,
        false,
        { reason: 'invalid_credentials', ip: clientIp }
      );

      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid credentials',
        requestId: req.requestId
      });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);

    if (!isValidPassword) {
      // Increment failed attempts
      user.failedAttempts = (user.failedAttempts || 0) + 1;

      // Lock account after 5 failed attempts
      if (user.failedAttempts >= 5) {
        user.lockedUntil = new Date(Date.now() + 30 * 60 * 1000).toISOString(); // 30 minutes
        
        await AuditLogger.logSecurityEvent(
          AuditEventType.SECURITY_VIOLATION,
          clientIp,
          { reason: 'account_locked_brute_force', userId: user.id }
        );
      }

      await AuditLogger.logAuthEvent(
        AuditEventType.AUTH_LOGIN_FAILURE,
        user.id,
        false,
        { reason: 'invalid_password', failedAttempts: user.failedAttempts, ip: clientIp }
      );

      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid credentials',
        requestId: req.requestId
      });
    }

    // Reset failed attempts on successful login
    user.failedAttempts = 0;
    user.lockedUntil = null;
    user.lastLogin = new Date().toISOString();

    // Generate tokens
    const accessToken = jwt.sign(
      {
        sub: user.id,
        username: user.username,
        type: 'access'
      },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRY }
    );

    const refreshToken = jwt.sign(
      {
        sub: user.id,
        type: 'refresh'
      },
      JWT_SECRET,
      { expiresIn: REFRESH_TOKEN_EXPIRY }
    );

    // Audit log
    await AuditLogger.logAuthEvent(
      AuditEventType.AUTH_LOGIN_SUCCESS,
      user.id,
      true,
      { ip: clientIp }
    );

    // Set secure cookie for refresh token
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
    });

    res.json({
      accessToken,
      expiresIn: 900, // 15 minutes in seconds
      tokenType: 'Bearer',
      requestId: req.requestId
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Authentication failed',
      requestId: req.requestId
    });
  }
});

/**
 * POST /logout - Invalidate session
 */
authRouter.post('/logout', async (req, res) => {
  try {
    // Clear refresh token cookie
    res.clearCookie('refreshToken', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict'
    });

    // Audit log
    await AuditLogger.logAuthEvent(
      AuditEventType.AUTH_LOGOUT,
      req.user?.id,
      true,
      {}
    );

    res.json({
      message: 'Logged out successfully',
      requestId: req.requestId
    });

  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Logout failed',
      requestId: req.requestId
    });
  }
});

/**
 * POST /refresh - Refresh access token
 */
authRouter.post('/refresh', async (req, res) => {
  try {
    const refreshToken = req.cookies?.refreshToken;

    if (!refreshToken) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Refresh token required',
        requestId: req.requestId
      });
    }

    // Verify refresh token
    const decoded = jwt.verify(refreshToken, JWT_SECRET);

    if (decoded.type !== 'refresh') {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid token type',
        requestId: req.requestId
      });
    }

    // Generate new access token
    const accessToken = jwt.sign(
      {
        sub: decoded.sub,
        type: 'access'
      },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRY }
    );

    await AuditLogger.logAuthEvent(
      AuditEventType.AUTH_TOKEN_REFRESH,
      decoded.sub,
      true,
      {}
    );

    res.json({
      accessToken,
      expiresIn: 900,
      tokenType: 'Bearer',
      requestId: req.requestId
    });

  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Refresh token expired',
        requestId: req.requestId
      });
    }

    console.error('Token refresh error:', error);
    res.status(401).json({
      error: 'Unauthorized',
      message: 'Invalid refresh token',
      requestId: req.requestId
    });
  }
});

