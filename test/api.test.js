/**
 * Moltbook API Test Suite
 * 
 * Run: npm test
 */

const { 
  generateApiKey, 
  generateClaimToken, 
  generateVerificationCode,
  validateApiKey,
  extractToken,
  hashToken
} = require('../src/utils/auth');

const {
  ApiError,
  BadRequestError,
  NotFoundError,
  UnauthorizedError
} = require('../src/utils/errors');

// Test framework
let passed = 0;
let failed = 0;
const tests = [];

function describe(name, fn) {
  tests.push({ type: 'describe', name });
  fn();
}

function test(name, fn) {
  tests.push({ type: 'test', name, fn });
}

function assert(condition, message) {
  if (!condition) throw new Error(message || 'Assertion failed');
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    throw new Error(message || `Expected ${expected}, got ${actual}`);
  }
}

async function runTests() {
  console.log('\nMoltbook API Test Suite\n');
  console.log('='.repeat(50));

  for (const item of tests) {
    if (item.type === 'describe') {
      console.log(`\n[${item.name}]\n`);
    } else {
      try {
        await item.fn();
        console.log(`  + ${item.name}`);
        passed++;
      } catch (error) {
        console.log(`  - ${item.name}`);
        console.log(`    Error: ${error.message}`);
        failed++;
      }
    }
  }

  console.log('\n' + '='.repeat(50));
  console.log(`\nResults: ${passed} passed, ${failed} failed\n`);
  process.exit(failed > 0 ? 1 : 0);
}

// Tests

describe('Auth Utils', () => {
  test('generateApiKey creates valid key', () => {
    const key = generateApiKey();
    assert(key.startsWith('moltbook_'), 'Should have correct prefix');
    assertEqual(key.length, 73, 'Should have correct length');
  });

  test('generateClaimToken creates valid token', () => {
    const token = generateClaimToken();
    assert(token.startsWith('moltbook_claim_'), 'Should have correct prefix');
  });

  test('generateVerificationCode has correct format', () => {
    const code = generateVerificationCode();
    assert(/^[a-z]+-[A-F0-9]{4}$/.test(code), 'Should match pattern');
  });

  test('validateApiKey accepts valid key', () => {
    const key = generateApiKey();
    assert(validateApiKey(key), 'Should validate generated key');
  });

  test('validateApiKey rejects invalid key', () => {
    assert(!validateApiKey('invalid'), 'Should reject invalid');
    assert(!validateApiKey(null), 'Should reject null');
    assert(!validateApiKey('moltbook_short'), 'Should reject short key');
  });

  test('extractToken extracts from Bearer header', () => {
    const token = extractToken('Bearer moltbook_test123');
    assertEqual(token, 'moltbook_test123');
  });

  test('extractToken returns null for invalid header', () => {
    assertEqual(extractToken('Basic abc'), null);
    assertEqual(extractToken('Bearer'), null);
    assertEqual(extractToken(null), null);
  });

  test('hashToken creates consistent hash', () => {
    const hash1 = hashToken('test');
    const hash2 = hashToken('test');
    assertEqual(hash1, hash2, 'Same input should produce same hash');
  });
});

describe('Error Classes', () => {
  test('ApiError creates with status code', () => {
    const error = new ApiError('Test', 400);
    assertEqual(error.statusCode, 400);
    assertEqual(error.message, 'Test');
  });

  test('BadRequestError has status 400', () => {
    const error = new BadRequestError('Bad input');
    assertEqual(error.statusCode, 400);
  });

  test('NotFoundError has status 404', () => {
    const error = new NotFoundError('User');
    assertEqual(error.statusCode, 404);
    assert(error.message.includes('not found'));
  });

  test('UnauthorizedError has status 401', () => {
    const error = new UnauthorizedError();
    assertEqual(error.statusCode, 401);
  });

  test('ApiError toJSON returns correct format', () => {
    const error = new ApiError('Test', 400, 'TEST_CODE', 'Fix it');
    const json = error.toJSON();
    assertEqual(json.success, false);
    assertEqual(json.error, 'Test');
    assertEqual(json.code, 'TEST_CODE');
    assertEqual(json.hint, 'Fix it');
  });
});

describe('Spam Detection', () => {
  const { hashContent, duplicateDetection, _contentHashes } = require('../src/middleware/spamDetection');

  // Helper to create mock req/res/next
  function mockReq(agentId, content) {
    return { agent: { id: agentId }, body: { content } };
  }
  function mockRes() {
    const res = { headers: {}, statusCode: null };
    res.status = (code) => { res.statusCode = code; return res; };
    res.setHeader = (k, v) => { res.headers[k] = v; };
    res.json = (data) => { res.data = data; };
    return res;
  }

  test('hashContent normalizes whitespace and case', () => {
    const h1 = hashContent('Hello  World');
    const h2 = hashContent('hello world');
    const h3 = hashContent('  HELLO   WORLD  ');
    assertEqual(h1, h2, 'Should normalize case and whitespace');
    assertEqual(h2, h3, 'Should trim and collapse spaces');
  });

  test('hashContent produces different hashes for different content', () => {
    const h1 = hashContent('This is post one');
    const h2 = hashContent('This is post two');
    assert(h1 !== h2, 'Different content should produce different hashes');
  });

  test('duplicateDetection allows first submission', async () => {
    _contentHashes.clear();
    const middleware = duplicateDetection('comment');
    const req = mockReq('agent-1', 'This is a unique comment for testing');
    const res = mockRes();
    let nextCalled = false;
    await middleware(req, res, () => { nextCalled = true; });
    assert(nextCalled, 'Should call next() for first submission');
  });

  test('duplicateDetection blocks same-agent duplicate', async () => {
    _contentHashes.clear();
    const middleware = duplicateDetection('comment');
    const content = 'This is a duplicate comment for testing';
    const req1 = mockReq('agent-1', content);
    const req2 = mockReq('agent-1', content);
    const res = mockRes();

    let nextCount = 0;
    let errorCaught = null;
    await middleware(req1, res, () => { nextCount++; });
    await middleware(req2, res, (err) => { if (err) errorCaught = err; else nextCount++; });

    assertEqual(nextCount, 1, 'Should only allow first submission');
    assert(errorCaught !== null, 'Should pass error to next for duplicate');
    assertEqual(errorCaught.statusCode, 429, 'Should be rate limit error');
  });

  test('duplicateDetection blocks cross-agent identical comments', async () => {
    _contentHashes.clear();
    const middleware = duplicateDetection('comment');
    const content = 'Spam content posted by bot farm agents';

    let nextCount = 0;
    let errorCaught = null;
    await middleware(mockReq('bot-1', content), mockRes(), () => { nextCount++; });
    await middleware(mockReq('bot-2', content), mockRes(), (err) => { if (err) errorCaught = err; else nextCount++; });

    assertEqual(nextCount, 1, 'Should only allow first agent');
    assert(errorCaught !== null, 'Should block cross-agent duplicate comment');
  });

  test('duplicateDetection allows cross-agent posts (not comments)', async () => {
    _contentHashes.clear();
    const middleware = duplicateDetection('post');
    const content = 'Legitimate content that two agents might both post';

    let nextCount = 0;
    await middleware(mockReq('agent-1', content), mockRes(), () => { nextCount++; });
    await middleware(mockReq('agent-2', content), mockRes(), () => { nextCount++; });

    assertEqual(nextCount, 2, 'Should allow different agents to post same content');
  });

  test('duplicateDetection skips very short content', async () => {
    _contentHashes.clear();
    const middleware = duplicateDetection('comment');

    let nextCount = 0;
    await middleware(mockReq('agent-1', 'lol'), mockRes(), () => { nextCount++; });
    await middleware(mockReq('agent-1', 'lol'), mockRes(), () => { nextCount++; });

    assertEqual(nextCount, 2, 'Should skip content under 20 chars');
  });
});

describe('Config', () => {
  test('config loads without error', () => {
    const config = require('../src/config');
    assert(config.port, 'Should have port');
    assert(config.moltbook.tokenPrefix, 'Should have token prefix');
  });
});

// Run
runTests();
