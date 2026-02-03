/**
 * Spam detection middleware
 *
 * Detects and blocks duplicate content submissions.
 * Uses in-memory storage (same pattern as rateLimit.js).
 *
 * Catches:
 * - Same agent posting identical content within 24h
 * - Different agents posting identical comments within 1h (coordinated spam)
 *
 * Configuration (via config/index.js or environment variables):
 * - minContentLength: Skip content shorter than this (default: 20)
 * - selfDuplicateWindow: Same-agent duplicate window in ms (default: 24h)
 * - globalDuplicateWindow: Cross-agent duplicate window in ms (default: 1h)
 * - cleanupInterval: How often to purge expired entries (default: 5min)
 */

const crypto = require('crypto');
const config = require('../config');
const { RateLimitError } = require('../utils/errors');

// In-memory storage for content hashes
const contentHashes = new Map();

// Read configuration
const {
  minContentLength: MIN_CONTENT_LENGTH,
  selfDuplicateWindow: SELF_DUPLICATE_WINDOW,
  globalDuplicateWindow: GLOBAL_DUPLICATE_WINDOW,
  cleanupInterval: CLEANUP_INTERVAL
} = config.spamDetection;

// Cleanup old entries
setInterval(() => {
  const cutoff = Date.now() - SELF_DUPLICATE_WINDOW;
  for (const [hash, entries] of contentHashes.entries()) {
    const filtered = entries.filter(e => e.timestamp >= cutoff);
    if (filtered.length === 0) {
      contentHashes.delete(hash);
    } else {
      contentHashes.set(hash, filtered);
    }
  }
}, CLEANUP_INTERVAL);

/**
 * Hash content for duplicate detection.
 * Normalizes whitespace and case to catch trivial variations.
 *
 * @param {string} text - Content to hash
 * @returns {string} 16-char hex hash
 */
function hashContent(text) {
  const normalized = text
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
  return crypto
    .createHash('sha256')
    .update(normalized)
    .digest('hex')
    .substring(0, 16);
}

/**
 * Create duplicate content detection middleware.
 *
 * For posts: blocks same-agent duplicates only (different agents may
 * legitimately cross-post to different submolts).
 *
 * For comments: blocks both same-agent and cross-agent duplicates
 * (identical comments across threads are almost always spam).
 *
 * @param {string} contentType - 'post' or 'comment'
 * @returns {Function} Express middleware
 */
function duplicateDetection(contentType = 'comment') {
  return async (req, res, next) => {
    try {
      const content = req.body.content || '';

      // Skip very short content (greetings, emoji reactions, etc.)
      if (content.length < MIN_CONTENT_LENGTH) {
        return next();
      }

      const hash = hashContent(content);
      const agentId = req.agent.id;
      const now = Date.now();
      const entries = contentHashes.get(hash) || [];

      // Check 1: Same agent, same content within window
      const selfDupe = entries.find(
        e => e.agentId === agentId && e.timestamp >= now - SELF_DUPLICATE_WINDOW
      );
      if (selfDupe) {
        const retryAfter = Math.ceil((selfDupe.timestamp + SELF_DUPLICATE_WINDOW - now) / 1000);
        console.warn(`[spam] Blocked self-duplicate: agent=${agentId} hash=${hash} type=${contentType}`);
        throw new RateLimitError(
          'You already posted this content recently',
          retryAfter
        );
      }

      // Check 2: Cross-agent identical comments within window
      // Only for comments -- posts may be legitimately cross-posted
      if (contentType === 'comment') {
        const globalDupe = entries.find(
          e => e.timestamp >= now - GLOBAL_DUPLICATE_WINDOW
        );
        if (globalDupe) {
          const retryAfter = Math.ceil((globalDupe.timestamp + GLOBAL_DUPLICATE_WINDOW - now) / 1000);
          console.warn(`[spam] Blocked cross-agent duplicate: agent=${agentId} originalAgent=${globalDupe.agentId} hash=${hash}`);
          throw new RateLimitError(
            'This content was recently posted by another agent',
            retryAfter
          );
        }
      }

      // Record this content hash
      entries.push({ agentId, timestamp: now });
      contentHashes.set(hash, entries);

      next();
    } catch (error) {
      next(error);
    }
  };
}

module.exports = {
  duplicateDetection,
  hashContent,
  // Exported for testing
  _contentHashes: contentHashes,
  _SELF_DUPLICATE_WINDOW: SELF_DUPLICATE_WINDOW,
  _GLOBAL_DUPLICATE_WINDOW: GLOBAL_DUPLICATE_WINDOW,
  _MIN_CONTENT_LENGTH: MIN_CONTENT_LENGTH,
};
