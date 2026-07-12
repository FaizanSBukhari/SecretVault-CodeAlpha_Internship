const jwt = require('jsonwebtoken');
require('dotenv').config();

function generateToken(userId, email, capabilities = []) {
  return jwt.sign(
    {
      userId,
      email,
      capabilities,
      iss: 'securevault',
      aud: 'securevault-api',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60 * 60
    },
    process.env.JWT_SECRET,
    { algorithm: 'HS256' }
  );
}

function verifyToken(token) {
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET, {
      algorithms: ['HS256']
    });
    return decoded;
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      throw new Error('Token expired');
    }
    if (error.name === 'JsonWebTokenError') {
      throw new Error('Invalid token');
    }
    throw error;
  }
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;
  
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ 
      error: 'Authentication required',
      details: 'Bearer token missing'
    });
  }

  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = verifyToken(token);
    req.user = decoded;
    next();
  } catch (error) {
    console.warn('Authentication failed:', error.message);
    return res.status(401).json({ 
      error: 'Authentication failed',
      details: error.message
    });
  }
}

function requireCapability(requiredCapability) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Not authenticated' });
    }

    if (!req.user.capabilities || !Array.isArray(req.user.capabilities)) {
      return res.status(403).json({ error: 'No capabilities assigned' });
    }

    const hasCapability = req.user.capabilities.includes(requiredCapability) ||
                         req.user.capabilities.includes('admin:all');

    if (!hasCapability) {
      console.warn('Capability check failed', {
        userId: req.user.userId,
        required: requiredCapability,
        has: req.user.capabilities
      });
      return res.status(403).json({ 
        error: 'Insufficient permissions',
        required: requiredCapability
      });
    }

    next();
  };
}

function requireAllCapabilities(requiredCapabilities) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Not authenticated' });
    }

    if (!req.user.capabilities || !Array.isArray(req.user.capabilities)) {
      return res.status(403).json({ error: 'No capabilities assigned' });
    }

    const hasAll = requiredCapabilities.every(cap => 
      req.user.capabilities.includes(cap) || req.user.capabilities.includes('admin:all')
    );

    if (!hasAll) {
      return res.status(403).json({ 
        error: 'Insufficient permissions',
        required: requiredCapabilities
      });
    }

    next();
  };
}

module.exports = {
  generateToken,
  verifyToken,
  authenticateToken,
  requireCapability,
  requireAllCapabilities
};
