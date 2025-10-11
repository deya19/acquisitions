import logger from '#config/logger.js';
import aj from '#src/config/archjet.js';
import { slidingWindow } from '@arcjet/node';

const sendError = (res, status, message, extra = {}) => {
  return res.status(status).json({
    error: 'Forbidden',
    message,
    ...extra,
  });
};

const securityMiddleware = async (req, res, next) => {
  try {
    const isDev = process.env.NODE_ENV === 'development';
    const userAgent = req.get('User-Agent') || '';
    const ip = req.ip;

    // ✅ Skip Arcjet checks in development or for Postman
    if (isDev || userAgent.includes('PostmanRuntime')) {
      return next();
    }

    // Determine user role and rate limit
    const role = req.user?.role || 'guest';
    let limit;

    switch (role) {
      case 'admin':
        limit = 20;
        break;
      case 'user':
        limit = 10;
        break;
      case 'guest':
      default:
        limit = 5;
        break;
    }

    // Create Arcjet client with sliding window rule
    const client = aj.withRule(
      slidingWindow({
        mode: 'LIVE',
        interval: '1m',
        max: limit,
        name: `${role}-rate-limit`,
      })
    );

    // Evaluate request security
    const decision = await client.protect(req);

    // 🧱 Handle denied requests
    if (decision.isDenied()) {
      const context = {
        ip,
        userAgent,
        path: req.path,
        method: req.method,
        service: 'acquisitions-api',
      };

      if (decision.reason.isBot()) {
        logger.warn('Bot request blocked', context);
        return sendError(res, 403, 'Automated requests are not allowed');
      }

      if (decision.reason.isShield()) {
        logger.warn('Shield blocked request', context);
        return sendError(res, 403, 'Request blocked by security policy');
      }

      if (decision.reason.isRateLimit()) {
        logger.warn('Rate limit exceeded', context);
        return sendError(res, 403, 'Too many requests');
      }
    }

    // ✅ Proceed if allowed
    next();

  } catch (e) {
    logger.error('Arcjet middleware error', { error: e.message, stack: e.stack });
    res.status(500).json({
      error: 'Internal server error',
      message: 'Something went wrong with security middleware',
    });
  }
};

export default securityMiddleware;
