const { Pool } = require('pg');
require('dotenv').config();

class Database {
  constructor() {
    this.pool = null;
    this.isConnected = false;
  }

  connect() {
    if (this.isConnected) {
      console.warn('Database already connected');
      return;
    }

    this.pool = new Pool({
      host: process.env.DB_HOST || 'localhost',
      port: parseInt(process.env.DB_PORT) || 5432,
      database: process.env.DB_NAME || 'securitydb',
      user: process.env.DB_USER || 'secureadmin',
      password: process.env.DB_PASSWORD || 'pass123',
      ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : false,
      max: 20,
      min: 2,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
    });

    this.pool.on('error', (err) => {
      console.error('Unexpected database error:', err);
      this.isConnected = false;
    });

    this.pool.on('connect', () => {
      console.log('✅ Database connected successfully');
      this.isConnected = true;
    });

    this.isConnected = true;
  }

  async query(text, params) {
    if (!this.isConnected) {
      this.connect();
    }

    const start = Date.now();
    
    try {
      const result = await this.pool.query(text, params);
      const duration = Date.now() - start;
      
      if (duration > 1000) {
        console.warn('⚠️ Slow query detected:', { duration: `${duration}ms` });
      }

      return result;
    } catch (error) {
      console.error('❌ Query failed:', error.message);
      throw error;
    }
  }

  async getClient() {
    if (!this.isConnected) {
      this.connect();
    }
    return this.pool.connect();
  }

  async close() {
    if (this.pool) {
      await this.pool.end();
      this.isConnected = false;
      console.log('Database connection closed');
    }
  }

  async healthCheck() {
    try {
      await this.query('SELECT 1');
      return { status: 'healthy', connected: this.isConnected };
    } catch (error) {
      return { status: 'unhealthy', error: error.message };
    }
  }
}

module.exports = new Database();
