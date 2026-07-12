const database = require('../utils/database');
require('dotenv').config();

// Pre-approved query templates (Capability-based)
const ALLOWED_QUERIES = {
  // User queries
  FIND_USER_BY_EMAIL: 'SELECT * FROM users WHERE email = $1',
  FIND_USER_BY_ID: 'SELECT * FROM users WHERE id = $1',
  CREATE_USER: 'INSERT INTO users (email, password_hash, encrypted_data, capabilities) VALUES ($1, $2, $3, $4) RETURNING id',
  UPDATE_USER: 'UPDATE users SET encrypted_data = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
  UPDATE_LOGIN: 'UPDATE users SET last_login = CURRENT_TIMESTAMP, failed_attempts = 0 WHERE id = $1',
  INCREMENT_FAILED: 'UPDATE users SET failed_attempts = failed_attempts + 1 WHERE email = $1',
  
  // Secret queries
  CREATE_SECRET: 'INSERT INTO secrets (user_id, encrypted_content, iv, auth_tag, metadata) VALUES ($1, $2, $3, $4, $5) RETURNING id',
  GET_USER_SECRETS: 'SELECT id, encrypted_content, iv, auth_tag FROM secrets WHERE user_id = $1',
  DELETE_SECRET: 'DELETE FROM secrets WHERE id = $1 AND user_id = $2',
  UPDATE_SECRET: 'UPDATE secrets SET encrypted_content = $1, iv = $2, auth_tag = $3, updated_at = CURRENT_TIMESTAMP WHERE id = $4 AND user_id = $5',
  
  // Audit queries
  CREATE_AUDIT: 'INSERT INTO audit_logs (user_id, action, ip_address, user_agent, resource, details, previous_hash, hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id',
  GET_AUDIT_LOGS: 'SELECT * FROM audit_logs WHERE user_id = $1 ORDER BY id DESC LIMIT $2',
};

class SQLInjectionProtection {
  static async executeQuery(queryName, params) {
    if (!ALLOWED_QUERIES[queryName]) {
      console.warn(`Unauthorized query attempt: ${queryName}`);
      throw new Error('Query not authorized');
    }

    const queryText = ALLOWED_QUERIES[queryName];
    
    this.validateParams(queryName, params);
    
    console.log(`Executing query: ${queryName}`);

    try {
      const result = await database.query(queryText, params);
      return result;
    } catch (error) {
      console.error(`Query execution failed: ${queryName}`, error);
      throw error;
    }
  }

  static validateParams(queryName, params) {
    if (!params) return;

    const suspiciousPatterns = [
      /[';]/,
      /--/,
      /\bOR\b.*=.*\bOR\b/i,
      /\bUNION\b.*\bSELECT\b/i,
      /\bSLEEP\b/i,
      /\bBENCHMARK\b/i,
      /\bLOAD_FILE\b/i,
      /\bINTO\s+OUTFILE\b/i,
    ];

    const stringParams = params.filter(p => typeof p === 'string');
    
    for (const param of stringParams) {
      for (const pattern of suspiciousPatterns) {
        if (pattern.test(param)) {
          console.warn('Suspicious parameter detected', { 
            query: queryName,
            param: param.substring(0, 50)
          });
          throw new Error('Invalid parameter detected');
        }
      }
    }
  }

  static getQueryTemplates() {
    return Object.keys(ALLOWED_QUERIES);
  }

  static injectQueryTemplate(queryName, queryText, adminToken) {
    if (adminToken !== process.env.ADMIN_TOKEN) {
      throw new Error('Unauthorized: Admin only');
    }

    if (!/\$\d+/.test(queryText)) {
      throw new Error('Query must use parameterized placeholders ($1, $2, ...)');
    }

    const dangerousPatterns = [
      /;\s*DROP\s+TABLE/i,
      /;\s*DELETE\s+FROM/i,
      /;\s*UPDATE\s+.*\s+SET/i,
      /;\s*INSERT\s+INTO/i,
      /;\s*EXEC\s+/i,
    ];

    for (const pattern of dangerousPatterns) {
      if (pattern.test(queryText)) {
        throw new Error('Query template contains dangerous SQL operations');
      }
    }

    ALLOWED_QUERIES[queryName] = queryText;
    
    console.log(`New query template injected: ${queryName}`);
    return { success: true, queryName, queryText };
  }
}

module.exports = { SQLInjectionProtection, ALLOWED_QUERIES };
