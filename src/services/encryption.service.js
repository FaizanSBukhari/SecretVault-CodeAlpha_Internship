const crypto = require('crypto');
const { promisify } = require('util');
require('dotenv').config();

class EncryptionService {
  constructor() {
    if (!process.env.ENCRYPTION_KEY) {
      throw new Error('ENCRYPTION_KEY environment variable is required');
    }
    this.key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
    this.algorithm = 'aes-256-gcm';
    this.randomBytes = promisify(crypto.randomBytes);
  }

  async encrypt(text) {
    try {
      const iv = await this.randomBytes(12);
      
      const cipher = crypto.createCipheriv(this.algorithm, this.key, iv);
      
      let encrypted = cipher.update(text, 'utf8', 'hex');
      encrypted += cipher.final('hex');
      
      const authTag = cipher.getAuthTag().toString('hex');
      
      return {
        encrypted,
        iv: iv.toString('hex'),
        authTag
      };
    } catch (error) {
      throw new Error(`Encryption failed: ${error.message}`);
    }
  }

  async decrypt(encrypted, ivHex, authTagHex) {
    try {
      const decipher = crypto.createDecipheriv(
        this.algorithm,
        this.key,
        Buffer.from(ivHex, 'hex')
      );
      
      decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
      
      let decrypted = decipher.update(encrypted, 'hex', 'utf8');
      decrypted += decipher.final('utf8');
      
      return decrypted;
    } catch (error) {
      throw new Error(`Decryption failed - possible tampering: ${error.message}`);
    }
  }

  generateHmac(data) {
    const hmac = crypto.createHmac('sha256', this.key);
    hmac.update(data);
    return hmac.digest('hex');
  }

  verifyHmac(data, signature) {
    const expected = this.generateHmac(data);
    return crypto.timingSafeEqual(
      Buffer.from(expected),
      Buffer.from(signature)
    );
  }
}

module.exports = new EncryptionService();
