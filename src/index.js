const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const database = require('./utils/database');
const encryption = require('./services/encryption.service');
const { SQLInjectionProtection } = require('./middleware/sql-injection-protection');
const { authenticateToken, generateToken, requireCapability } = require('./middleware/auth');

const app = express();

// Security Middleware
app.use(helmet({
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  },
  hidePoweredBy: true,
  noSniff: true,
  xssFilter: true,
}));

// CORS
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true,
}));

// Compression
app.use(compression());

// Rate Limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests, please try again later.' }
});
app.use('/api', limiter);

// Logging
app.use(morgan('dev'));

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// SQL Injection pattern detection middleware
app.use((req, res, next) => {
  const suspiciousPatterns = [
    /[';]/, /--/, /\bOR\b.*=.*\bOR\b/i,
    /\bUNION\b.*\bSELECT\b/i, /\bSLEEP\b/i
  ];
  
  const body = JSON.stringify(req.body || {});
  const query = JSON.stringify(req.query || {});
  const params = JSON.stringify(req.params || {});
  const allInput = body + query + params;
  
  for (const pattern of suspiciousPatterns) {
    if (pattern.test(allInput)) {
      console.warn('Potential SQL injection blocked', {
        ip: req.ip,
        path: req.path,
        method: req.method
      });
      return res.status(400).json({ error: 'Invalid input detected' });
    }
  }
  
  next();
});

// Health check
app.get('/health', async (req, res) => {
  const dbHealth = await database.healthCheck();
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    database: dbHealth
  });
});

// ==================== AUTHENTICATION ENDPOINTS ====================

// Register
app.post('/api/register', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password || password.length < 8) {
      return res.status(400).json({ error: 'Invalid input' });
    }

    const existingUser = await SQLInjectionProtection.executeQuery(
      'FIND_USER_BY_EMAIL',
      [email]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({ error: 'User already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, parseInt(process.env.SALT_ROUNDS) || 10);

    const encrypted = await encryption.encrypt(JSON.stringify({
      email,
      role: 'user',
      created: new Date().toISOString()
    }));

    const result = await SQLInjectionProtection.executeQuery(
      'CREATE_USER',
      [
        email,
        hashedPassword,
        encrypted.encrypted,
        ['secret:read', 'secret:write', 'secret:delete']
      ]
    );

    const userId = result.rows[0].id;
    const token = generateToken(userId, email, ['secret:read']);

    res.status(201).json({
      message: 'User registered successfully',
      token,
      user: { id: userId, email }
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Registration failed' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    const result = await SQLInjectionProtection.executeQuery(
      'FIND_USER_BY_EMAIL',
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = result.rows[0];

    const isValid = await bcrypt.compare(password, user.password_hash);

    if (!isValid) {
      await SQLInjectionProtection.executeQuery('INCREMENT_FAILED', [email]);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    await SQLInjectionProtection.executeQuery('UPDATE_LOGIN', [user.id]);

    const token = generateToken(user.id, user.email, user.capabilities);

    res.json({
      message: 'Login successful',
      token,
      user: { id: user.id, email: user.email, capabilities: user.capabilities }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Login failed' });
  }
});

// ==================== SECURE DATA STORAGE ====================

// Store secret
app.post('/api/secrets',
  authenticateToken,
  requireCapability('secret:write'),
  async (req, res) => {
    try {
      const { content, metadata = {} } = req.body;
      const userId = req.user.userId;

      const encrypted = await encryption.encrypt(content);

      const result = await SQLInjectionProtection.executeQuery('CREATE_SECRET', [
        userId,
        encrypted.encrypted,
        encrypted.iv,
        encrypted.authTag,
        JSON.stringify(metadata)
      ]);

      res.status(201).json({
        message: 'Secret stored successfully',
        id: result.rows[0].id
      });

    } catch (error) {
      console.error('Store secret error:', error);
      res.status(500).json({ error: 'Failed to store secret' });
    }
  }
);

// Read secrets
app.get('/api/secrets',
  authenticateToken,
  requireCapability('secret:read'),
  async (req, res) => {
    try {
      const userId = req.user.userId;

      const result = await SQLInjectionProtection.executeQuery(
        'GET_USER_SECRETS',
        [userId]
      );

      const secrets = await Promise.all(
        result.rows.map(async (row) => {
          try {
            const decrypted = await encryption.decrypt(
              row.encrypted_content,
              row.iv,
              row.auth_tag
            );
            return {
              id: row.id,
              content: decrypted,
              created_at: row.created_at
            };
          } catch (error) {
            return {
              id: row.id,
              content: '[Encrypted - Tampered]',
              error: 'Decryption failed'
            };
          }
        })
      );

      res.json({ secrets });

    } catch (error) {
      console.error('Read secrets error:', error);
      res.status(500).json({ error: 'Failed to read secrets' });
    }
  }
);

// Delete secret
app.delete('/api/secrets/:id',
  authenticateToken,
  requireCapability('secret:delete'),
  async (req, res) => {
    try {
      const userId = req.user.userId;
      const secretId = parseInt(req.params.id);

      const result = await SQLInjectionProtection.executeQuery('DELETE_SECRET', [
        secretId,
        userId
      ]);

      if (result.rowCount === 0) {
        return res.status(404).json({ error: 'Secret not found' });
      }

      res.json({ message: 'Secret deleted successfully' });

    } catch (error) {
      console.error('Delete secret error:', error);
      res.status(500).json({ error: 'Failed to delete secret' });
    }
  }
);

// ==================== ADMIN ENDPOINT ====================

app.post('/api/admin/queries',
  authenticateToken,
  requireCapability('admin:all'),
  async (req, res) => {
    try {
      const { queryName, queryText, adminToken } = req.body;

      const result = SQLInjectionProtection.injectQueryTemplate(
        queryName,
        queryText,
        adminToken
      );

      res.json({
        message: 'Query template injected successfully',
        result
      });

    } catch (error) {
      console.error('Query injection error:', error);
      res.status(403).json({ error: error.message });
    }
  }
);

// ==================== ERROR HANDLING ====================

app.use((req, res) => {
  res.status(404).json({ error: 'Endpoint not found' });
});

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ 
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : undefined
  });
});

// Start server
const PORT = process.env.PORT || 3000;

async function startServer() {
  try {
    database.connect();
    await database.healthCheck();
    
    app.listen(PORT, () => {
      console.log(`🚀 Server running on http://localhost:${PORT}`);
      console.log(`🔐 Encryption: AES-256-GCM enabled`);
      console.log(`🛡️  SQL Injection Protection: Active`);
    });
  } catch (error) {
    console.error('Failed to start server:', error);
    process.exit(1);
  }
}

startServer();

module.exports = { app };
