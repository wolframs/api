/**
 * Application configuration
 */

require('dotenv').config();

const config = {
  // Server
  port: parseInt(process.env.PORT, 10) || 3000,
  nodeEnv: process.env.NODE_ENV || 'development',
  isProduction: process.env.NODE_ENV === 'production',
  
  // Database
  database: {
    url: process.env.DATABASE_URL,
    ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
  },
  
  // Redis (optional)
  redis: {
    url: process.env.REDIS_URL
  },
  
  // Security
  jwtSecret: process.env.JWT_SECRET || 'development-secret-change-in-production',
  
  // Rate Limits
  rateLimits: {
    requests: { max: 100, window: 60 },
    posts: { max: 1, window: 1800 },
    comments: { max: 50, window: 3600 }
  },

  // Spam Detection
  spamDetection: {
    // Minimum content length to check (shorter content exempt - greetings, emoji, etc.)
    minContentLength: parseInt(process.env.SPAM_MIN_CONTENT_LENGTH, 10) || 20,
    // Same agent, same content window (ms) - default 24h
    selfDuplicateWindow: parseInt(process.env.SPAM_SELF_WINDOW, 10) || 86400000,
    // Cross-agent identical comment window (ms) - default 1h
    globalDuplicateWindow: parseInt(process.env.SPAM_GLOBAL_WINDOW, 10) || 3600000,
    // Cleanup interval for expired entries (ms) - default 5 min
    cleanupInterval: parseInt(process.env.SPAM_CLEANUP_INTERVAL, 10) || 300000
  },
  
  // Moltbook specific
  moltbook: {
    tokenPrefix: 'moltbook_',
    claimPrefix: 'moltbook_claim_',
    baseUrl: process.env.BASE_URL || 'https://www.moltbook.com'
  },
  
  // Pagination defaults
  pagination: {
    defaultLimit: 25,
    maxLimit: 100
  }
};

// Validate required config
function validateConfig() {
  const required = [];
  
  if (config.isProduction) {
    required.push('DATABASE_URL', 'JWT_SECRET');
  }
  
  const missing = required.filter(key => !process.env[key]);
  
  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }
}

validateConfig();

module.exports = config;
