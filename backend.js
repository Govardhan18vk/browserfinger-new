const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const redis = require('redis');
const { Pool } = require('pg');
const crypto = require('crypto');
const stringSimilarity = require('string-similarity');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({ origin: "*" }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------------- REQUEST LOGGER ----------------

app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const ms = Date.now() - start;
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} -> ${res.statusCode} (${ms}ms)`);
  });
  next();
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ---------------- REDIS ----------------

const redisClient = redis.createClient({
  url: 'redis://localhost:6379'
});

let inMemoryCache = new Map();
let redisAvailable = false;

(async () => {
  try {
    await redisClient.connect();
    console.log('Connected to Redis');
    redisAvailable = true;
  } catch {
    console.log('Redis not available, using in-memory cache');
  }
})();

// ---------------- POSTGRES ----------------

const db = new Pool({
  host:     process.env.PGHOST     || 'localhost',
  port:     process.env.PGPORT     || 5432,
  database: process.env.PGDATABASE,
  user:     process.env.PGUSER,
  password: process.env.PGPASSWORD,
});

async function initializeDatabase() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS fingerprints (
      id SERIAL PRIMARY KEY,
      fingerprint_hash VARCHAR(64) NOT NULL,
      user_agent TEXT,
      platform VARCHAR(255),
      canvas VARCHAR(64),
      webgl VARCHAR(64),
      audio VARCHAR(64),
      public_ip VARCHAR(45),
      color_depth VARCHAR(20),
      screen_resolution VARCHAR(50),
      timezone VARCHAR(50),
      language VARCHAR(50),
      fonts TEXT,
      plugins TEXT,
      local_storage BOOLEAN,
      indexed_db BOOLEAN,
      open_database BOOLEAN,
      vpn_detected BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      last_visit TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      visit_count INTEGER DEFAULT 1
    )
  `);
  console.log('PostgreSQL database initialized');
}

initializeDatabase().catch(console.error);

// ---------------- FINGERPRINT LOGIC ----------------

// Weights sum to 1.0. Audio replaces a small portion redistributed from
// canvas and webgl, which are already well-represented signals.
const weights = {
  plugins:           0.175,
  fonts:             0.158,
  canvas:            0.088,
  user_agent:        0.113,
  webgl:             0.078,
  audio:             0.060,   // new
  language:          0.068,
  screen_resolution: 0.054,
  public_ip:         0.045,
  platform:          0.040,
  timezone:          0.034,
  local_storage:     0.024,
  indexed_db:        0.022,
  open_database:     0.022,
  color_depth:       0.019,
};

const thresholds = { user_agent: 0.8, fonts: 0.7, plugins: 0.7, default: 1.0 };
const FINGERPRINT_THRESHOLD = 0.75;

function calculateSimilarity(str1, str2) {
  if (!str1 || !str2) return 0;
  return stringSimilarity.compareTwoStrings(String(str1), String(str2));
}

async function compareFingerprints(newFp, storedFp) {
  const longFeatures = ['user_agent', 'fonts', 'plugins'];
  let judgeList = [], totalWeight = 0;
  for (const feature in weights) {
    const threshold = thresholds[feature] || thresholds.default;
    if (!newFp[feature] || !storedFp[feature]) continue;
    totalWeight += weights[feature];
    const sim = longFeatures.includes(feature)
      ? calculateSimilarity(newFp[feature], storedFp[feature])
      : newFp[feature] === storedFp[feature] ? 1 : 0;
    judgeList.push(longFeatures.includes(feature)
      ? (sim >= threshold ? weights[feature] : 0)
      : sim * weights[feature]);
  }
  return judgeList.reduce((s, v) => s + v, 0) / totalWeight;
}

function sanitizeFingerprintData(fpData) {
  return {
    fingerprint_hash: fpData.fingerprint_hash,
    user_agent:       String(fpData.userAgent || ''),
    platform:         String(fpData.platform || ''),
    canvas:           String(fpData.canvas || ''),
    webgl:            String(fpData.webgl || ''),
    audio:            String(fpData.audio || ''),        // new
    public_ip:        String(fpData.public_ip || ''),
    color_depth:      String(fpData.color_depth || ''),
    screen_resolution:String(fpData.screen_resolution || ''),
    timezone:         String(fpData.timezone || ''),
    language:         String(fpData.language || ''),
    fonts:   Array.isArray(fpData.fonts)   ? fpData.fonts.join(', ')   : String(fpData.fonts   || ''),
    plugins: Array.isArray(fpData.plugins) ? fpData.plugins.join(', ') : String(fpData.plugins || ''),
    local_storage:    !!fpData.local_storage,
    indexed_db:       !!fpData.indexed_db,
    open_database:    !!fpData.open_database,
    vpn_detected:     !!fpData.vpn_detected,             // new
  };
}

// ---------------- CACHE ----------------

async function getFromCache(key) {
  if (redisAvailable) { try { return await redisClient.get(key); } catch { } }
  return inMemoryCache.get(key) || null;
}

async function setToCache(key, value, expiry = 86400) {
  if (redisAvailable) { try { await redisClient.set(key, value, { EX: expiry }); return; } catch { } }
  inMemoryCache.set(key, value);
}

// ---------------- API ----------------

app.post('/api/fingerprint', async (req, res) => {
  const tag = `[/api/fingerprint]`;
  console.log(`\n${tag} <- request received from ${req.ip}`);

  try {
    const rawData = req.body;
    const fpHash = crypto.createHash('sha256').update(JSON.stringify(rawData)).digest('hex');
    rawData.fingerprint_hash = fpHash;
    const fpData = sanitizeFingerprintData(rawData);
    console.log(`${tag} hash: ${fpHash.slice(0, 12)}...`);

    // 1. Cache hit
    const cached = await getFromCache(`fp:${fpHash}`);
    if (cached) {
      console.log(`${tag} cache hit -> responding from ${redisAvailable ? 'Redis' : 'in-memory cache'}`);
      const parsed = JSON.parse(cached);
      const { rows } = await db.query(
        'SELECT last_visit, visit_count FROM fingerprints WHERE id = $1', [parsed.id]
      );
      await db.query(
        'UPDATE fingerprints SET visit_count = visit_count + 1, last_visit = NOW() WHERE id = $1', [parsed.id]
      );
      await setToCache(`fp:${fpHash}`, JSON.stringify({ id: parsed.id }));
      return res.json({
        isNewVisitor:  false,
        lastVisit:     rows[0].last_visit,
        visitCount:    rows[0].visit_count + 1,
        similarity:    1,
        vpnDetected:   fpData.vpn_detected,
      });
    }

    // 2. Full DB scan
    console.log(`${tag} cache miss -> scanning PostgreSQL`);
    const { rows: allRows } = await db.query('SELECT * FROM fingerprints');
    console.log(`${tag} comparing against ${allRows.length} stored fingerprint(s)`);

    let matchFound = false, matchedFp = null, similarity_result = 0;
    for (const stored of allRows) {
      const similarity = await compareFingerprints(fpData, stored);
      if (similarity >= FINGERPRINT_THRESHOLD) {
        similarity_result = similarity;
        matchFound = true;
        matchedFp = stored;
        break;
      }
    }

    // 3. Fuzzy match found
    if (matchFound) {
      console.log(`${tag} fuzzy match (score: ${(similarity_result * 100).toFixed(1)}%) -> responding from PostgreSQL`);
      await db.query(
        'UPDATE fingerprints SET visit_count = visit_count + 1, last_visit = NOW(), vpn_detected = $2 WHERE id = $1',
        [matchedFp.id, fpData.vpn_detected]
      );
      await setToCache(`fp:${fpHash}`, JSON.stringify({ id: matchedFp.id }));
      return res.json({
        isNewVisitor: false,
        lastVisit:    matchedFp.last_visit,
        visitCount:   matchedFp.visit_count + 1,
        similarity:   similarity_result,
        vpnDetected:  fpData.vpn_detected,
      });
    }

    // 4. New visitor -- insert
    console.log(`${tag} no match -> inserting new fingerprint into PostgreSQL`);
    const { rows: inserted } = await db.query(`
      INSERT INTO fingerprints
        (fingerprint_hash, user_agent, platform, canvas, webgl, audio, public_ip,
         color_depth, screen_resolution, timezone, language, fonts, plugins,
         local_storage, indexed_db, open_database, vpn_detected)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
      RETURNING id
    `, [
      fpData.fingerprint_hash, fpData.user_agent,  fpData.platform,
      fpData.canvas,           fpData.webgl,        fpData.audio,
      fpData.public_ip,        fpData.color_depth,  fpData.screen_resolution,
      fpData.timezone,         fpData.language,     fpData.fonts,
      fpData.plugins,          fpData.local_storage,fpData.indexed_db,
      fpData.open_database,    fpData.vpn_detected,
    ]);

    await setToCache(`fp:${fpHash}`, JSON.stringify({ id: inserted[0].id }));
    console.log(`${tag} inserted with id=${inserted[0].id}`);
    return res.json({
      isNewVisitor: true,
      visitCount:   1,
      vpnDetected:  fpData.vpn_detected,
    });

  } catch (error) {
    console.error(`${tag} error:`, error.message);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------- SERVER ----------------

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});