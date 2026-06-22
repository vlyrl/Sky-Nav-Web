const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

// ── Minimal .env loader (no dependency) ──────────────────────────────────────
// Reads KEY=value lines from a .env file next to server.js into process.env.
(function loadDotEnv() {
  try {
    const txt = fs.readFileSync(path.join(__dirname, '.env'), 'utf8');
    for (const line of txt.split('\n')) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/i);
      if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  } catch { /* no .env file — fall back to real env vars / defaults */ }
})();

const app = express();
const PORT = process.env.PORT || 3000;

// ── Config (secrets come from .env — see .env.example) ───────────────────────
const AEROAPI_KEY  = process.env.AEROAPI_KEY || '';
const AEROAPI_BASE = 'https://aeroapi.flightaware.com/aeroapi';

app.use(cors());
app.use(express.json());

// Always serve fresh index.html — prevents the browser from running stale cached
// JS/CSS after an update (must come before express.static so it wins for '/').
app.get(['/', '/index.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ══════════════════════════════════════════════════════════════════════════
//  Auth — self-contained email/password accounts (Node crypto, no extra deps)
//  Passwords are scrypt-hashed with a per-user salt; sessions are stateless
//  HMAC-signed tokens. Users persist to users.json next to server.js.
// ══════════════════════════════════════════════════════════════════════════
const crypto = require('crypto');
const USERS_FILE = path.join(__dirname, 'users.json');
// Stable secret so tokens survive restarts. Override via env in production.
const AUTH_SECRET = process.env.AUTH_SECRET || 'skynav-dev-secret-change-me-7f3a9c';
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;   // 30 days

function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return {}; }
}
function saveUsers(u) {
  try { fs.writeFileSync(USERS_FILE, JSON.stringify(u, null, 2)); } catch (e) { console.error('saveUsers', e); }
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function b64url(buf) { return Buffer.from(buf).toString('base64url'); }
function signToken(email) {
  const payload = b64url(JSON.stringify({ email, exp: Date.now() + TOKEN_TTL_MS }));
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expect = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  if (sig.length !== expect.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!data.exp || data.exp < Date.now()) return null;
    return data.email;
  } catch { return null; }
}
function publicUser(u) { return { email: u.email, name: u.name, createdAt: u.createdAt }; }

app.post('/api/auth/register', (req, res) => {
  const { email, password, name } = req.body || {};
  const e = (email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) return res.status(400).json({ error: 'Enter a valid email.' });
  if (!password || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  const users = loadUsers();
  if (users[e]) return res.status(409).json({ error: 'An account with that email already exists.' });
  const salt = crypto.randomBytes(16).toString('hex');
  users[e] = { email: e, name: (name || e.split('@')[0]).trim(), salt, hash: hashPassword(password, salt), createdAt: new Date().toISOString() };
  saveUsers(users);
  res.json({ token: signToken(e), user: publicUser(users[e]) });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const e = (email || '').trim().toLowerCase();
  const users = loadUsers();
  const u = users[e];
  // Constant-ish time: always hash before comparing
  const candidate = u ? hashPassword(password || '', u.salt) : '';
  if (!u || candidate.length !== u.hash.length || !crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(u.hash)))
    return res.status(401).json({ error: 'Incorrect email or password.' });
  res.json({ token: signToken(e), user: publicUser(u) });
});

app.get('/api/auth/me', (req, res) => {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const email = verifyToken(token);
  if (!email) return res.status(401).json({ error: 'Not authenticated.' });
  const u = loadUsers()[email];
  if (!u) return res.status(401).json({ error: 'Account not found.' });
  res.json({ user: publicUser(u) });
});

// Never expose the user store (password hashes) via static serving
app.use((req, res, next) => {
  if (/^\/users\.json/i.test(req.path)) return res.status(403).end();
  next();
});

app.use(express.static(path.join(__dirname)));

// ── Cache TTLs (shared across ALL users) ─────────────────────────────────────
const TTL = {
  FLIGHT:  10 * 60_000,   // 10 min  — status/ETA barely changes mid-flight
  BOARD:   10 * 60_000,   // 10 min  — gate/time assignments stable for many mins
  WEATHER: 60_000,        // 1 min   — free via aviationweather.gov, keep near-live
  OPENSKY: 32_000,        // 32 s    — live positions, keep fresh
};

// ── Shared in-memory cache — one copy serves every connected user ─────────────
const apiCache = new Map();
let cacheHits = 0, cacheMisses = 0;

function cacheGet(key) {
  const entry = apiCache.get(key);
  if (!entry) { cacheMisses++; return null; }
  if (Date.now() > entry.expiresAt) { apiCache.delete(key); cacheMisses++; return null; }
  cacheHits++;
  return entry.data;
}

function cacheSet(key, data, ttlMs) {
  // Evict oldest 10% when over 2000 entries to keep memory bounded
  if (apiCache.size >= 2000) {
    const sorted = [...apiCache.entries()].sort((a, b) => a[1].expiresAt - b[1].expiresAt);
    sorted.slice(0, 200).forEach(([k]) => apiCache.delete(k));
  }
  apiCache.set(key, { data, expiresAt: Date.now() + ttlMs });
}

// In-flight dedup — if 50 users request the same flight at once, only one goes upstream
const inflight = new Map();

async function cachedAeroGet(cacheKey, aeroPath, query = {}, ttlMs = TTL.FLIGHT) {
  const hit = cacheGet(cacheKey);
  if (hit) return hit;

  if (inflight.has(cacheKey)) return inflight.get(cacheKey);

  const promise = aeroGet(aeroPath, query).then(data => {
    cacheSet(cacheKey, data, ttlMs);
    inflight.delete(cacheKey);
    console.log(`[cache] MISS → stored ${cacheKey} for ${ttlMs/60000}min`);
    return data;
  }).catch(err => {
    inflight.delete(cacheKey);
    throw err;
  });

  inflight.set(cacheKey, promise);
  return promise;
}

// ── AeroAPI proxy helper ──────────────────────────────────────────────────────
async function aeroGet(aeroPath, query = {}) {
  const url = new URL(AEROAPI_BASE + aeroPath);
  Object.entries(query).forEach(([k, v]) => url.searchParams.set(k, v));
  const res = await fetch(url.toString(), {
    headers: { 'x-apikey': AEROAPI_KEY, 'Accept': 'application/json; charset=utf-8' }
  });
  if (!res.ok) {
    const err = await res.text();
    throw { status: res.status, message: err };
  }
  return res.json();
}

function isoNoMs(date) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function dayWindow(dateStr) {
  const d = dateStr ? new Date(dateStr) : new Date();
  const dayStart = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const start = isoNoMs(new Date(dayStart.getTime() - 6 * 3600 * 1000));
  const end   = isoNoMs(new Date(dayStart.getTime() + 30 * 3600 * 1000));
  return { start, end };
}

// Round offsetHours to nearest 0.5h so cache keys are stable across slight timing diffs
function roundOffset(offsetH) {
  return Math.round(parseFloat(offsetH) * 2) / 2;
}


// ── OpenSky — OAuth2 client-credentials + per-viewport cache ──────────────────
// OpenSky retired HTTP Basic (username/password) auth in 2025. The REST API now
// uses the OAuth2 Client Credentials flow. Generate a client in your OpenSky
// account → API Clients, then paste the id/secret below (backend only).
const OPENSKY_CLIENT_ID     = process.env.OPENSKY_CLIENT_ID || 'skynavflight-api-client';
const OPENSKY_CLIENT_SECRET = process.env.OPENSKY_CLIENT_SECRET || '';   // from .env
const OPENSKY_TOKEN_URL     = 'https://auth.opensky-network.org/auth/realms/opensky-network/protocol/openid-connect/token';

const OPENSKY_TTL          = 60_000;        // per-bbox cache lifetime (longer = fewer credits)
const OPENSKY_CREDIT_FLOOR = 200;           // stop calling when remaining credits dip below this

// Token cache
let _osToken = null, _osTokenExp = 0;
// Live state shared with the dashboard / credit guard
let openskyCreditsRemaining = null;     // from X-Rate-Limit-Remaining
let openskyBlockedUntil     = 0;        // epoch ms; set on 429
// Per-viewport position cache: key = rounded bbox → { at, data }
const openskyBoxCache = new Map();

async function getOpenSkyToken() {
  const now = Date.now();
  if (_osToken && now < _osTokenExp - 60_000) return _osToken;
  if (!OPENSKY_CLIENT_SECRET) throw { status: 401, message: 'OpenSky client secret not configured' };
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: OPENSKY_CLIENT_ID,
    client_secret: OPENSKY_CLIENT_SECRET,
  });
  const r = await fetch(OPENSKY_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!r.ok) throw { status: r.status, message: 'OpenSky token request failed: ' + await r.text() };
  const j = await r.json();
  _osToken    = j.access_token;
  _osTokenExp = now + (j.expires_in || 1800) * 1000;
  return _osToken;
}

// Round bbox to 1° grid so nearby viewports share a cache entry (better hit rate)
function bboxKey(mLat, mLon, MLat, MLon) {
  const r = n => Math.round(n);
  return `${r(mLat)},${r(mLon)},${r(MLat)},${r(MLon)}`;
}

function mapOpenSkyStates(states) {
  return (states || [])
    .filter(s => s[5] != null && s[6] != null)
    .map(s => ({
      icao24:       s[0],
      callsign:     (s[1] || '').trim(),
      origin:       s[2],
      fa_flight_id: s[0],
      ident:        (s[1] || '').trim() || s[0],
      ident_iata:   (s[1] || '').trim() || null,
      on_ground:    !!s[8],
      squawk:       s[14] || null,    // transponder code (7700/7600/7500 = emergency)
      last_position: {
        latitude:     s[6],
        longitude:    s[5],
        altitude:     s[13] != null ? Math.round(s[13] * 3.28084 / 100) : (s[7] != null ? Math.round(s[7] * 3.28084 / 100) : null),
        groundspeed:  s[9]  != null ? Math.round(s[9] * 1.94384) : null,
        heading:      s[10] != null ? Math.round(s[10]) : 0,
        vertical_rate: s[11],
        timestamp:    new Date(s[3] * 1000).toISOString(),
      }
    }));
}

// Fetch live states bounded to a viewport. Costs ~1–2 credits vs 4 for global.
async function fetchOpenSky(bbox) {
  const now = Date.now();

  // Credit guard — if we recently got 429'd, don't keep hammering
  if (now < openskyBlockedUntil) {
    throw { status: 429, message: 'OpenSky rate-limited', retryAfter: Math.ceil((openskyBlockedUntil - now) / 1000) };
  }
  if (openskyCreditsRemaining != null && openskyCreditsRemaining < OPENSKY_CREDIT_FLOOR) {
    throw { status: 429, message: 'OpenSky credit floor reached', creditFloor: true };
  }

  // Default to a world box if none supplied (costs more — avoid)
  const mLat = bbox ? bbox.mLat : -90, MLat = bbox ? bbox.MLat : 90;
  const mLon = bbox ? bbox.mLon : -180, MLon = bbox ? bbox.MLon : 180;
  const key = bboxKey(mLat, mLon, MLat, MLon);

  const cached = openskyBoxCache.get(key);
  if (cached && now - cached.at < OPENSKY_TTL) return cached.data;

  const token = await getOpenSkyToken();
  const qs = bbox ? `?lamin=${mLat}&lomin=${mLon}&lamax=${MLat}&lomax=${MLon}` : '';
  const r = await fetch(`https://opensky-network.org/api/states/all${qs}`, {
    headers: { 'Accept': 'application/json', 'Authorization': 'Bearer ' + token },
  });

  // Track remaining credits + handle rate-limit
  const rem = r.headers.get('x-rate-limit-remaining');
  if (rem != null) openskyCreditsRemaining = parseInt(rem, 10);
  if (r.status === 429) {
    const ra = parseInt(r.headers.get('x-rate-limit-retry-after-seconds') || '600', 10);
    openskyBlockedUntil = now + ra * 1000;
    throw { status: 429, message: 'OpenSky rate-limited', retryAfter: ra };
  }
  if (r.status === 401) { _osToken = null; }   // force token refresh next call
  if (!r.ok) throw { status: r.status, message: await r.text() };

  const data = await r.json();
  const mapped = mapOpenSkyStates(data.states);

  // Cap cache size
  if (openskyBoxCache.size > 60) openskyBoxCache.delete(openskyBoxCache.keys().next().value);
  openskyBoxCache.set(key, { at: now, data: mapped });
  return mapped;
}

// ── Per-endpoint call tracking ────────────────────────────────────────────────
const callLog = {
  flight: { hits: 0, misses: 0 },
  board:  { hits: 0, misses: 0 },
  weather:{ hits: 0, misses: 0 },
  live:   { hits: 0, misses: 0 },
};
const serverStart = Date.now();

// ── Routes ────────────────────────────────────────────────────────────────────

// Live flights — OpenSky (OAuth2, viewport-bounded to save credits)
app.get('/api/live', async (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=30');
  try {
    const { minLat, minLon, maxLat, maxLon } = req.query;
    const hasBox = [minLat, minLon, maxLat, maxLon].every(v => v != null);
    const mLat = parseFloat(minLat), MLat = parseFloat(maxLat);
    const mLon = parseFloat(minLon), MLon = parseFloat(maxLon);
    // Fetch already bounded upstream → only ~1–2 credits per call
    const all = await fetchOpenSky(hasBox ? { mLat, mLon, MLat, MLon } : null);
    callLog.live.hits++;
    // Upstream is already bounded, but re-filter to the exact box (cache grid is 1°)
    const flights = hasBox ? all.filter(f =>
      f.last_position.latitude  >= mLat && f.last_position.latitude  <= MLat &&
      f.last_position.longitude >= mLon && f.last_position.longitude <= MLon
    ) : all;
    res.json({ flights, creditsRemaining: openskyCreditsRemaining });
  } catch (e) {
    // Tell the frontend explicitly when OpenSky is rate-limited / out of credits
    // so it can fall back to VATSIM instead of silently showing an empty map.
    const blocked = e.status === 429 || e.creditFloor;
    if (blocked) {
      console.warn('OpenSky blocked:', e.message, e.retryAfter ? `(retry ${e.retryAfter}s)` : '');
      return res.json({ flights: [], openskyBlocked: true, retryAfter: e.retryAfter || null,
        reason: e.creditFloor ? 'credits' : 'ratelimit' });
    }
    console.warn('OpenSky unavailable:', e.message || e.status);
    res.json({ flights: [] });
  }
});

// Flight lookup — 10 min shared cache
app.get('/api/flights/:ident', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const ident = req.params.ident.toUpperCase().replace(/\s/g, '');
    const { start, end } = dayWindow(req.query.date);
    const key = `flight:${ident}:${start.slice(0,10)}`;
    const cached = cacheGet(key);
    if (cached) { callLog.flight.hits++; return res.json(cached); }
    callLog.flight.misses++;
    const data = await cachedAeroGet(key, `/flights/${ident}`, { start, end, max_pages: 1 }, TTL.FLIGHT);
    res.json(data);
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || 'Server error' });
  }
});

// Flight track — actual positions the aircraft has been
app.get('/api/flights/:ident/track', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const ident = req.params.ident.toUpperCase().replace(/\s/g, '');
    const key = `track:${ident}:${Math.floor(Date.now() / TTL.FLIGHT)}`;
    const cached = cacheGet(key);
    if (cached) { callLog.flight.hits++; return res.json(cached); }
    callLog.flight.misses++;
    const data = await cachedAeroGet(key, `/flights/${ident}/track`, {}, TTL.FLIGHT);
    res.json(data);
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || 'Track unavailable' });
  }
});

// Airport departures — 10 min shared cache
app.get('/api/airports/:code/departures', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const code    = req.params.code.toUpperCase();
    const offsetH = roundOffset(req.query.offsetHours || 0);
    const offset  = offsetH * 3600 * 1000;
    const base    = Date.now() + offset;
    const endpoint = offsetH > 1
      ? `/airports/${code}/flights/scheduled_departures`
      : `/airports/${code}/flights/departures`;
    const key = `dep:${code}:${offsetH}:${Math.floor(base / TTL.BOARD)}`;
    const cached = cacheGet(key);
    if (cached) { callLog.board.hits++; return res.json({ departures: cached.departures || cached.scheduled_departures || [] }); }
    callLog.board.misses++;
    const raw = await cachedAeroGet(key, endpoint, {
      start: isoNoMs(new Date(base - 3600 * 1000)),
      end:   isoNoMs(new Date(base + 5 * 3600 * 1000)),
      max_pages: 1,
    }, TTL.BOARD);
    res.json({ departures: raw.departures || raw.scheduled_departures || [] });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || 'Server error' });
  }
});

// Airport arrivals — 10 min shared cache
app.get('/api/airports/:code/arrivals', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const code    = req.params.code.toUpperCase();
    const offsetH = roundOffset(req.query.offsetHours || 0);
    const offset  = offsetH * 3600 * 1000;
    const base    = Date.now() + offset;
    const endpoint = offsetH > 1
      ? `/airports/${code}/flights/scheduled_arrivals`
      : `/airports/${code}/flights/arrivals`;
    const key = `arr:${code}:${offsetH}:${Math.floor(base / TTL.BOARD)}`;
    const cached = cacheGet(key);
    if (cached) { callLog.board.hits++; return res.json({ arrivals: cached.arrivals || cached.scheduled_arrivals || [] }); }
    callLog.board.misses++;
    const raw = await cachedAeroGet(key, endpoint, {
      start: isoNoMs(new Date(base - 3600 * 1000)),
      end:   isoNoMs(new Date(base + 5 * 3600 * 1000)),
      max_pages: 1,
    }, TTL.BOARD);
    res.json({ arrivals: raw.arrivals || raw.scheduled_arrivals || [] });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || 'Server error' });
  }
});

// Airport weather — FREE via aviationweather.gov (official FAA/NOAA METAR)
// Replaces AeroAPI weather endpoint entirely at zero cost
// Cache 20 min — METARs update every 30-60 min at most airports
const wxCache = new Map();
app.get('/api/airports/:code/weather', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const code    = req.params.code.toUpperCase();
    // aviationweather.gov uses ICAO codes (4-letter); if given IATA (3-letter) prepend K for US
    const icao    = code.length === 3 ? `K${code}` : code;
    const cacheKey = `wx:${icao}`;
    const cached   = wxCache.get(cacheKey);
    if (cached && Date.now() < cached.exp) { callLog.weather.hits++; return res.json(cached.data); }
    callLog.weather.misses++;

    const url = `https://aviationweather.gov/api/data/metar?ids=${icao}&format=json`;
    const r   = await fetch(url, { headers: { 'Accept': 'application/json' } });
    if (!r.ok) throw { status: r.status, message: await r.text() };
    const raw = await r.json();
    const obs = raw[0];
    if (!obs) return res.json({ observations: [] });

    // Normalise to the same shape the frontend renderWeather() expects
    const data = {
      observations: [{
        airport_code:      icao,
        temp_air:          obs.temp,
        temp_dewpoint:     obs.dewp,
        temp_perceived:    obs.temp,   // not in METAR — use same as air temp
        relative_humidity: obs.rhum ?? null,
        wind_speed:        obs.wspd,
        wind_direction:    obs.wdir === 'VRB' ? null : obs.wdir,
        wind_speed_gust:   obs.wgst ?? 0,
        wind_units:        'KT',
        wind_friendly:     obs.wspd != null ? `${obs.wspd}kt` : null,
        visibility:        obs.visib === '10+' ? 10 : parseFloat(obs.visib) || null,
        visibility_units:  'SM',
        pressure:          obs.altim ? (obs.altim * 0.02953).toFixed(2) * 1 : null,
        pressure_units:    'in Hg',
        cloud_friendly:    cloudFriendly(obs.cover),
        conditions:        null,
        raw_data:          obs.rawOb || '',
        time:              obs.reportTime,
      }]
    };

    wxCache.set(cacheKey, { data, exp: Date.now() + TTL.WEATHER });
    res.json(data);
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || 'Weather unavailable' });
  }
});

function cloudFriendly(cover) {
  const map = { SKC:'Clear', CLR:'Clear', FEW:'Few clouds', SCT:'Scattered clouds', BKN:'Broken clouds', OVC:'Overcast', VV:'Vertical visibility' };
  return map[cover] || cover || '';
}

// VATSIM live data — free public feed, updates every 15s
let vatsimCache = null;
let vatsimCacheAt = 0;
app.get('/api/vatsim', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const now = Date.now();
    if (vatsimCache && now - vatsimCacheAt < 15_000) return res.json(vatsimCache);

    const r = await fetch('https://data.vatsim.net/v3/vatsim-data.json', {
      headers: { 'Accept': 'application/json', 'User-Agent': 'SkyNav/1.0' }
    });
    if (!r.ok) throw new Error(`VATSIM ${r.status}`);
    const raw = await r.json();

    // Normalise pilots → same shape as OpenSky flights
    const flights = (raw.pilots || []).map(p => {
      const fp  = p.flight_plan || {};
      const dep = fp.departure || '';
      const arr = fp.arrival   || '';
      // Convert ICAO airport codes to IATA where trivial (strip leading K for US)
      const toIata = code => code.length === 4 && code[0] === 'K' ? code.slice(1) : code;
      const vId = `VATSIM-${p.cid}`;
      return {
        fa_flight_id:  vId,
        icao24:        vId,
        ident:         p.callsign,
        ident_iata:    p.callsign,
        callsign:      p.callsign,
        aircraft_type: fp.aircraft_short || fp.aircraft || null,
        // Match AeroAPI's origin/destination shape so the whole frontend works unchanged
        origin:      dep ? { code_iata: toIata(dep), code: dep, city: '' } : null,
        destination: arr ? { code_iata: toIata(arr), code: arr, city: '' } : null,
        on_ground:   p.groundspeed < 30 && p.altitude < 500,
        squawk:      p.transponder || null,   // 7700/7600/7500 = emergency
        last_position: {
          latitude:    p.latitude,
          longitude:   p.longitude,
          // Hundreds of feet — matches OpenSky convention used by the live map & sidebar
          altitude:    Math.round((p.altitude || 0) / 100),
          heading:     p.heading,
          groundspeed: p.groundspeed,
          timestamp:   p.last_updated,
        },
        // Extra VATSIM-specific fields shown in detail panel
        _vatsim: {
          cid:        p.cid,
          name:       p.name,
          route:      fp.route      || '',
          remarks:    fp.remarks    || '',
          cruise_alt: fp.altitude   || '',
          dep_time:   fp.deptime    || '',
          aircraft:   fp.aircraft   || '',
        },
      };
    });

    vatsimCache = { flights, _source: 'vatsim', _updated: raw.general?.update_timestamp };
    vatsimCacheAt = now;

    // Apply bounding box filter if requested
    const { minLat, maxLat, minLon, maxLon } = req.query;
    if (minLat != null) {
      const mLat = +minLat, MLat = +maxLat, mLon = +minLon, MLon = +maxLon;
      const filtered = flights.filter(f => {
        const { latitude: lat, longitude: lon } = f.last_position;
        return lat >= mLat && lat <= MLat && lon >= mLon && lon <= MLon;
      });
      return res.json({ ...vatsimCache, flights: filtered });
    }
    res.json(vatsimCache);
  } catch (e) {
    console.error('VATSIM fetch failed:', e.message);
    if (vatsimCache) return res.json(vatsimCache); // serve stale on error
    res.status(503).json({ error: 'VATSIM unavailable', flights: [] });
  }
});

// OpenWeatherMap tile proxy — keeps the OWM key server-side.
// Free OWM tier includes Weather Maps 1.0 layers: wind_new, clouds_new,
// precipitation_new, temp_new, pressure_new. Get a free key at
// https://openweathermap.org/api → API keys (takes ~2h to activate).
const OWM_KEY = process.env.OWM_KEY || '';   // from .env
const OWM_LAYERS = new Set(['wind_new', 'clouds_new', 'precipitation_new', 'temp_new', 'pressure_new']);

async function proxyOwmTile(layer, z, x, y, res) {
  if (!OWM_LAYERS.has(layer)) return res.status(400).end();
  try {
    const url = `https://tile.openweathermap.org/map/${layer}/${z}/${x}/${y}.png?appid=${OWM_KEY}`;
    const r = await fetch(url);
    if (!r.ok) return res.status(r.status).end();
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'public, max-age=600');
    res.send(buf);
  } catch (e) { res.status(500).end(); }
}

// Generic layer proxy (clouds, wind, etc.)
app.get('/api/owm-tile/:layer/:z/:x/:y.png', (req, res) => {
  const { layer, z, x, y } = req.params;
  proxyOwmTile(layer, z, x, y, res);
});
// Back-compat alias for the existing wind route
app.get('/api/wind-tile/:z/:x/:y.png', (req, res) => {
  const { z, x, y } = req.params;
  proxyOwmTile('wind_new', z, x, y, res);
});

// TRACON boundaries — static file, long browser cache
// ── Airline+type → known registration with planespotters photo ────────────────
// Key: "{IATA_airline}_{ICAO_type}"  Value: registration (verified on planespotters)
const AIRLINE_TYPE_REG = {
  // ── American Airlines ──────────────────────────────────────────────────────
  'AA_A319':'N103US','AA_A320':'N103US','AA_A321':'N102NN',
  'AA_A20N':'N400AN','AA_A21N':'N102NN',
  'AA_B737':'N360AA','AA_B738':'N360AA','AA_B752':'N176AA',
  'AA_B763':'N394AN','AA_B772':'N750AN','AA_B77W':'N720AN',
  'AA_B788':'N802AN','AA_B789':'N821AN',
  // ── United Airlines ───────────────────────────────────────────────────────
  'UA_A319':'N843UA','UA_A320':'N415UA',
  'UA_B737':'N14219','UA_B738':'N14219','UA_B739':'N37422',
  'UA_B37M':'N27290','UA_B38M':'N27290',
  'UA_B752':'N57855','UA_B763':'N76502',
  'UA_B772':'N2332U','UA_B777':'N225UA',
  'UA_B788':'N26906','UA_B789':'N26906',
  // ── Delta Air Lines ───────────────────────────────────────────────────────
  'DL_A319':'N827NW','DL_A320':'N313US','DL_A321':'N102DN',
  'DL_A20N':'N910DU','DL_A21N':'N910DU',
  'DL_B737':'N302DQ','DL_B738':'N302DQ','DL_B739':'N830DN',
  'DL_B752':'N502DN','DL_B763':'N826MH','DL_B764':'N826MH',
  'DL_B772':'N703TW','DL_B777':'N862DA',
  'DL_B788':'N832MH','DL_B789':'N832MH',
  // ── Southwest ─────────────────────────────────────────────────────────────
  'WN_B737':'N963WN','WN_B738':'N963WN','WN_B739':'N8620C',
  'WN_B37M':'N8705Q','WN_B38M':'N8705Q',
  // ── JetBlue ───────────────────────────────────────────────────────────────
  'B6_A319':'N504JB','B6_A320':'N537JB','B6_A321':'N281JB',
  'B6_A20N':'N3024J','B6_A21N':'N281JB',
  // ── Alaska Airlines ───────────────────────────────────────────────────────
  'AS_B737':'N855AS','AS_B738':'N855AS','AS_B739':'N317AS',
  'AS_B38M':'N913AK',
  // ── Spirit ────────────────────────────────────────────────────────────────
  'NK_A319':'N502NK','NK_A320':'N641NK','NK_A321':'N671NK',
  'NK_A20N':'N962NK','NK_A21N':'N671NK',
  // ── Frontier ──────────────────────────────────────────────────────────────
  'F9_A319':'N210FR','F9_A320':'N210FR','F9_A321':'N705FR',
  'F9_A20N':'N210FR','F9_A21N':'N705FR',
  // ── Hawaiian Airlines ─────────────────────────────────────────────────────
  'HA_A332':'N380HA','HA_A333':'N380HA','HA_A321':'N581HA','HA_A21N':'N584HA',
  // ── Allegiant Air ─────────────────────────────────────────────────────────
  'G4_A319':'N221NV','G4_A320':'N426NV',
  // ── Sun Country ───────────────────────────────────────────────────────────
  'SY_B737':'N808SY','SY_B738':'N808SY',
  // ── British Airways ───────────────────────────────────────────────────────
  'BA_A319':'G-EUOA','BA_A320':'G-EUUA','BA_A321':'G-EUXG',
  'BA_A20N':'G-TTNA','BA_A21N':'G-NEOP',
  'BA_B744':'G-BNWA','BA_B748':'G-XWBA',
  'BA_B772':'G-VIIB','BA_B77W':'G-STBB',
  'BA_B787':'G-ZBJG','BA_B788':'G-ZBJG','BA_B789':'G-ZBKA',
  // ── Lufthansa ─────────────────────────────────────────────────────────────
  'LH_A319':'D-AILF','LH_A320':'D-AIQN','LH_A321':'D-AIRX',
  'LH_A20N':'D-AINN','LH_A21N':'D-AIEC',
  'LH_A333':'D-AIKF','LH_A343':'D-AIGA',
  'LH_A359':'D-AIXI','LH_A35K':'D-AIXI',
  'LH_B744':'D-ABVS','LH_B748':'D-ABYT','LH_B772':'D-AIMK',
  // ── Air France ────────────────────────────────────────────────────────────
  'AF_A318':'F-GUGN','AF_A319':'F-GRXC','AF_A320':'F-GKXT',
  'AF_A321':'F-GTAE','AF_A20N':'F-HEPG','AF_A21N':'F-HBNI',
  'AF_A332':'F-GZCB','AF_A333':'F-GZCP',
  'AF_B772':'F-GSQJ','AF_B77W':'F-GSQE',
  'AF_A380':'F-HPJA','AF_A388':'F-HPJA',
  // ── KLM ───────────────────────────────────────────────────────────────────
  'KL_B737':'PH-BGQ','KL_B738':'PH-BGQ','KL_B739':'PH-BXE',
  'KL_B772':'PH-BQA','KL_B77W':'PH-BVD','KL_B789':'PH-BHO',
  // ── Emirates ──────────────────────────────────────────────────────────────
  'EK_A380':'A6-EDA','EK_A388':'A6-EDA',
  'EK_B77W':'A6-EPA','EK_B772':'A6-EMD',
  // ── Qatar Airways ─────────────────────────────────────────────────────────
  'QR_A320':'A7-AHQ','QR_A350':'A7-ALB','QR_A359':'A7-ALB',
  'QR_B77W':'A7-BAC','QR_B789':'A7-BCB',
  // ── Singapore Airlines ────────────────────────────────────────────────────
  'SQ_A350':'9V-SMF','SQ_A359':'9V-SMF','SQ_A388':'9V-SKA',
  'SQ_B77W':'9V-SWA','SQ_B789':'9V-SCA',
  // ── Cathay Pacific ────────────────────────────────────────────────────────
  'CX_A350':'B-LGA','CX_B77W':'B-KPA','CX_B744':'B-HOX',
  // ── Korean Air ────────────────────────────────────────────────────────────
  'KE_B77W':'HL7534','KE_B789':'HL8085','KE_A380':'HL7611','KE_A388':'HL7611',
  // ── Turkish Airlines ──────────────────────────────────────────────────────
  'TK_B737':'TC-JFA','TK_B738':'TC-JFA','TK_A20N':'TC-LNA','TK_A21N':'TC-LNA',
  'TK_B77W':'TC-JOD','TK_A333':'TC-JII',
  // ── Etihad ────────────────────────────────────────────────────────────────
  'EY_A388':'A6-APA','EY_A380':'A6-APA',
  'EY_B789':'A6-BLB','EY_B77W':'A6-ETD','EY_A321':'A6-EYH','EY_A21N':'A6-EYH',
  // ── Qantas ────────────────────────────────────────────────────────────────
  'QF_A388':'VH-OEJ','QF_A380':'VH-OEJ',
  'QF_B789':'VH-ZNA','QF_A333':'VH-EBL','QF_A332':'VH-VZA',
  // ── Air Canada ────────────────────────────────────────────────────────────
  'AC_B789':'C-FGDT','AC_B764':'C-GHPU','AC_A333':'C-FIVQ',
  'AC_B38M':'C-FNND','AC_B37M':'C-FNND',
  // ── WestJet ───────────────────────────────────────────────────────────────
  'WS_B738':'C-GWSB','WS_B37M':'C-GWJT','WS_B38M':'C-GWJT',
  // ── Swiss ─────────────────────────────────────────────────────────────────
  'LX_A343':'HB-JBA','LX_B77W':'HB-JHB','LX_A321':'HB-JNA','LX_A21N':'HB-JNA',
  // ── Iberia ────────────────────────────────────────────────────────────────
  'IB_A359':'EC-LYR','IB_A350':'EC-LYR','IB_A21N':'EC-MXV','IB_A321':'EC-MXV',
  'IB_A320':'EC-IZY',
  // ── Vueling ───────────────────────────────────────────────────────────────
  'VY_A320':'EC-MKL','VY_A20N':'EC-NCU',
  // ── Norwegian ─────────────────────────────────────────────────────────────
  'DY_B38M':'LN-NIA','DY_B37M':'LN-NIA',
  // ── Wizz Air ──────────────────────────────────────────────────────────────
  'W6_A20N':'HA-LWI','W6_A321':'HA-LXA','W6_A21N':'HA-LXA',
  // ── Virgin Atlantic ───────────────────────────────────────────────────────
  'VS_B789':'G-VLUX','VS_A330':'G-VWHO','VS_B744':'G-VIBE',
  // ── Aer Lingus ────────────────────────────────────────────────────────────
  'EI_A320':'EI-DEB','EI_A321':'EI-LBS','EI_A20N':'EI-GEY',
  // ── SAS ───────────────────────────────────────────────────────────────────
  'SK_B738':'LN-RPM','SK_A320':'LN-RRU','SK_A20N':'SE-ROH',
  // ── Finnair ───────────────────────────────────────────────────────────────
  'AY_B763':'OH-LWB','AY_A359':'OH-LZA','AY_A350':'OH-LZA','AY_A321':'OH-LKF',
  // ── Austrian ──────────────────────────────────────────────────────────────
  'OS_B777':'OE-LPB','OS_A320':'OE-LND','OS_A321':'OE-LEC','OS_B767':'OE-LQD',
  // ── LOT Polish ────────────────────────────────────────────────────────────
  'LO_B787':'SP-LDA','LO_B788':'SP-LDA','LO_B789':'SP-LDA','LO_B738':'SP-LWA',
  // ── Eurowings ─────────────────────────────────────────────────────────────
  'EW_B738':'D-ABNI','EW_A320':'D-AEWM',
  // ── Condor ────────────────────────────────────────────────────────────────
  'DE_B767':'D-ABUA','DE_B763':'D-ABUA','DE_A320':'D-AICD',
  // ── TUI Airways ───────────────────────────────────────────────────────────
  'BY_B787':'G-TUIA','BY_B788':'G-TUIA','BY_B789':'G-TUIA',
  // ── Jet2 ──────────────────────────────────────────────────────────────────
  'LS_B738':'G-DRTM',
  // ── Ryanair ───────────────────────────────────────────────────────────────
  'FR_B737':'EI-DLG','FR_B738':'EI-DLG',
  // ── easyJet ───────────────────────────────────────────────────────────────
  'U2_A319':'G-EZAA','U2_A320':'G-EZWA',
  // ── Pegasus ───────────────────────────────────────────────────────────────
  'PC_A20N':'TC-NBJ','PC_A320':'TC-CRB','PC_A321':'TC-ACI',
  // ── airBaltic ─────────────────────────────────────────────────────────────
  'BT_A220':'YL-CSK','BT_A320':'YL-AAQ',
  // ── Japan Airlines ────────────────────────────────────────────────────────
  'JL_B744':'JA8980','JL_B747':'JA8980',
  'JL_B777':'JA731J','JL_B788':'JA846J','JL_B789':'JA846J',
  // ── ANA ───────────────────────────────────────────────────────────────────
  'NH_B777':'JA741A','NH_B789':'JA798A','NH_B763':'JA601A',
  // ── China Southern ────────────────────────────────────────────────────────
  'CZ_A388':'B-2056','CZ_A380':'B-2056',
  'CZ_B789':'B-1466','CZ_B738':'B-2726',
  // ── Air China ─────────────────────────────────────────────────────────────
  'CA_B777':'B-2476','CA_B744':'B-2035','CA_B738':'B-5178',
  // ── China Eastern ─────────────────────────────────────────────────────────
  'MU_A332':'B-2688','MU_A320':'B-5571','MU_A35K':'B-308W','MU_A350':'B-308W',
  // ── Asiana ────────────────────────────────────────────────────────────────
  'OZ_A388':'HL7621','OZ_A380':'HL7621',
  'OZ_B777':'HL7630','OZ_B744':'HL7584','OZ_A330':'HL7774',
  // ── Thai Airways ──────────────────────────────────────────────────────────
  'TG_A388':'HS-TGW','TG_A380':'HS-TGW',
  'TG_B772':'HS-TJF','TG_A333':'HS-TBD',
  // ── Malaysia Airlines ─────────────────────────────────────────────────────
  'MH_A388':'9M-MTK','MH_A380':'9M-MTK',
  'MH_B738':'9M-MXD','MH_A333':'9M-MAB',
  // ── Air India ─────────────────────────────────────────────────────────────
  'AI_B789':'VT-ESB','AI_B77W':'VT-ANC','AI_B772':'VT-ANQ',
  // ── IndiGo ────────────────────────────────────────────────────────────────
  'IG_A20N':'VT-IGS','6E_A20N':'VT-IGS','6E_A320':'VT-JXA','6E_A321':'VT-ITO',
  // ── Ethiopian ─────────────────────────────────────────────────────────────
  'ET_B789':'ET-ATJ','ET_A359':'ET-AQO','ET_A350':'ET-AQO','ET_B772':'ET-AWM',
  // ── EgyptAir ──────────────────────────────────────────────────────────────
  'MS_B772':'SU-GCB','MS_B789':'SU-GDL','MS_A332':'SU-GBI',
  // ── Saudi Arabian ─────────────────────────────────────────────────────────
  'SV_B777':'HZ-ANA','SV_B789':'HZ-ARC','SV_A321':'HZ-AKF',
  // ── flydubai ──────────────────────────────────────────────────────────────
  'FZ_B38M':'A6-FDA','FZ_B738':'A6-FEA',
  // ── Air Arabia ────────────────────────────────────────────────────────────
  'G9_A320':'A6-ANM','G9_A20N':'A6-AOJ',
  // ── Gulf Air ──────────────────────────────────────────────────────────────
  'GF_B789':'A9C-KD','GF_A321':'A9C-FA','GF_A320':'A9C-NA',
  // ── Oman Air ──────────────────────────────────────────────────────────────
  'WY_B789':'A4O-DG',
  // ── Royal Jordanian ───────────────────────────────────────────────────────
  'RJ_A321':'JY-AYN','RJ_B788':'JY-BAC',
  // ── LATAM ─────────────────────────────────────────────────────────────────
  'LA_B789':'CC-BGO','LA_B763':'CC-BDA','LA_A321':'CC-BAU',
  // ── Copa Airlines ─────────────────────────────────────────────────────────
  'CM_B738':'HP-1537CMP','CM_B38M':'HP-1725CMP',
  // ── Avianca ───────────────────────────────────────────────────────────────
  'AV_B789':'N785AV',
  // ── Aeromexico ────────────────────────────────────────────────────────────
  'AM_B772':'XA-AMX','AM_B789':'XA-AMO','AM_B738':'XA-MAR',
  // ── GOL ───────────────────────────────────────────────────────────────────
  'G3_B738':'PR-GXA','G3_B38M':'PR-GXJ',
  // ── Azul ──────────────────────────────────────────────────────────────────
  'AD_A20N':'PR-AKA','AD_E195':'PR-AIX',
  // ── LATAM Brasil ─────────────────────────────────────────────────────────
  'JJ_A321':'PT-MOA','JJ_B763':'PT-MXO',
  // ── Air New Zealand ───────────────────────────────────────────────────────
  'NZ_B789':'ZK-NZE','NZ_A320':'ZK-OKB','NZ_B773':'ZK-OXA',
  // ── Jetstar ───────────────────────────────────────────────────────────────
  'JQ_A320':'VH-VQJ','JQ_A321':'VH-VKI','JQ_B787':'VH-VFY','JQ_B788':'VH-VFY',
  // ── Virgin Australia ──────────────────────────────────────────────────────
  'VA_B738':'VH-YID','VA_B737':'VH-YFJ','VA_A320':'VH-VPH',
  // ── Scoot ─────────────────────────────────────────────────────────────────
  'TR_B788':'9V-OFA','TR_B789':'9V-OJA',
  // ── AirAsia ───────────────────────────────────────────────────────────────
  'AK_A320':'9M-AHH','AK_A20N':'9M-AJX',
  // ── AirAsia X ─────────────────────────────────────────────────────────────
  'D7_A333':'9M-XXA','D7_A359':'9M-XXC',
  // ── Batik Air ─────────────────────────────────────────────────────────────
  'OD_A320':'9M-LCK','OD_B738':'9M-LNL',
  // ── Cebu Pacific ──────────────────────────────────────────────────────────
  '5J_A320':'RP-C3346',
  // ── Philippine Airlines ───────────────────────────────────────────────────
  'PR_A321':'RP-C7775','PR_A350':'RP-C8762',
  // ── Vietnam Airlines ──────────────────────────────────────────────────────
  'VN_A350':'VN-A862','VN_B787':'VN-A899','VN_B788':'VN-A899','VN_A321':'VN-A149',
  // ── VietJet ───────────────────────────────────────────────────────────────
  'VJ_A320':'VN-A669','VJ_A20N':'VN-A625',
  // ── Bangkok Airways ───────────────────────────────────────────────────────
  'PG_A320':'HS-PPB',
  // ── Garuda Indonesia ──────────────────────────────────────────────────────
  'GA_B777':'PK-GIJ','GA_A330':'PK-GMU',
  // ── Lion Air ──────────────────────────────────────────────────────────────
  'JT_B738':'PK-LPV','JT_B37M':'PK-LKF',
  // ── Citilink ──────────────────────────────────────────────────────────────
  'QG_A320':'PK-GLP',
  // ── Sichuan Airlines ──────────────────────────────────────────────────────
  '3U_A20N':'B-305V',
  // ── Hainan Airlines ───────────────────────────────────────────────────────
  'HU_B737':'B-2479','HU_B789':'B-1216',
  // ── Xiamen Airlines ───────────────────────────────────────────────────────
  'MF_B738':'B-5492','MF_B38M':'B-1557',
  // ── Shenzhen Airlines ─────────────────────────────────────────────────────
  'ZH_A320':'B-8700','ZH_B38M':'B-1398',
  // ── Air Macau ─────────────────────────────────────────────────────────────
  'NX_A321':'B-MBM',
  // ── EVA Air ───────────────────────────────────────────────────────────────
  'BR_B777':'B-16701','BR_B789':'B-16781','BR_A321':'B-16411',
  // ── China Airlines ────────────────────────────────────────────────────────
  'CI_A350':'B-18101','CI_B744':'B-18301','CI_B738':'B-18805',
  // ── Starlux ───────────────────────────────────────────────────────────────
  'JX_A321':'B-58201','JX_A359':'B-58301',
  // ── SpiceJet ──────────────────────────────────────────────────────────────
  'SG_B738':'VT-SJG','SG_B37M':'VT-SYZ',
  // ── GoFirst ───────────────────────────────────────────────────────────────
  'G8_A320':'VT-GOO','G8_A20N':'VT-GOR',
  // ── Vistara ───────────────────────────────────────────────────────────────
  'UK_A320':'VT-TNH','UK_B787':'VT-TSP',
  // ── Jazeera Airways ───────────────────────────────────────────────────────
  'J9_A20N':'9K-CAL',
  // ── Kuwait Airways ────────────────────────────────────────────────────────
  'KU_A320':'9K-APA','KU_B777':'9K-AOD',
  // ── Middle East Airlines ──────────────────────────────────────────────────
  'ME_A321':'OD-MRR',
  // ── Air Algerie ───────────────────────────────────────────────────────────
  'AH_A330':'7T-VJO',
  // ── Royal Air Maroc ───────────────────────────────────────────────────────
  'AT_A321':'CN-RGF','AT_B738':'CN-RNM','AT_B789':'CN-ROT',
  // ── EgyptAir extras ───────────────────────────────────────────────────────
  'MS_B737':'SU-GEB','MS_A320':'SU-GDP',
  // ── Ethiopian extras ──────────────────────────────────────────────────────
  'ET_A350':'ET-AOT','ET_B773':'ET-APS',
  // ── South African Airways ─────────────────────────────────────────────────
  'SA_A340':'ZS-SNA','SA_A320':'ZS-SNH',
  // ── Air Transat ───────────────────────────────────────────────────────────
  'TS_A321':'C-GTSH','TS_A330':'C-GVAT',
  // ── Swoop ─────────────────────────────────────────────────────────────────
  'WO_B738':'C-FPLS',
  // ── Interjet ──────────────────────────────────────────────────────────────
  '4O_A320':'XA-TUE',
  // ── VivaAerobus ───────────────────────────────────────────────────────────
  'VB_A320':'XA-VAM','VB_A20N':'XA-VAH',
  // ── Volaris ───────────────────────────────────────────────────────────────
  'Y4_A319':'XA-VOI','Y4_A20N':'XA-VLL',
  // ── Transavia ─────────────────────────────────────────────────────────────
  'HV_B738':'PH-HXK',
  // ── Volotea ───────────────────────────────────────────────────────────────
  'V7_A319':'EC-NHF','V7_A320':'EC-MJU',
  // ── Air Europa ────────────────────────────────────────────────────────────
  'UX_B738':'EC-LYM','UX_B787':'EC-MYB',
  // ── Binter Canarias ───────────────────────────────────────────────────────
  'NT_AT75':'EC-MXY',
  // ── Corendon ──────────────────────────────────────────────────────────────
  'CAI_B738':'TC-COH',
  // ── AtlasGlobal ───────────────────────────────────────────────────────────
  'KK_A320':'TC-AGU',
  // ── SunExpress ────────────────────────────────────────────────────────────
  'XQ_B738':'TC-SUZ',
  // ── Eurowings Discover ────────────────────────────────────────────────────
  '4U_A320':'OE-IVQ','4U_A319':'OE-IHM',
  // ── Helvetic ──────────────────────────────────────────────────────────────
  '2L_A220':'HB-AZA',
  // ── SAS extras ───────────────────────────────────────────────────────────
  'SK_A319':'OY-KBM','SK_A333':'OY-KCA',
  // ── Nordica ───────────────────────────────────────────────────────────────
  'OV_A320':'ES-SAX','OV_A321':'ES-SAT',
  // ── Bulgaria Air ──────────────────────────────────────────────────────────
  'FB_A319':'LZ-FBB',
  // ── Air Serbia ────────────────────────────────────────────────────────────
  'JU_A319':'YU-APH','JU_A320':'YU-APA',
  // ── Croatia Airlines ──────────────────────────────────────────────────────
  'OU_A320':'9A-CTL',
  // ── Czech Airlines ────────────────────────────────────────────────────────
  'OK_A320':'OK-MEL',
  // ── Turkish extras ────────────────────────────────────────────────────────
  'TK_B38M':'TC-LCC','TK_A21N':'TC-JYA',
  // ── Norwegian extras ──────────────────────────────────────────────────────
  'DX_B38M':'SE-RUA',
  // ── TUI extras ────────────────────────────────────────────────────────────
  'BY_A321':'G-POWI','BY_B789':'G-TUII',
  // ── Jet2 extras ───────────────────────────────────────────────────────────
  'LS_B738':'G-FDZB',
  // ── Ryanair extras ────────────────────────────────────────────────────────
  'FR_B38M':'EI-IMM',
  // ── Virgin America (historical) ───────────────────────────────────────────
  'VX_A319':'N927VA',
  // ── JetBlue extras ────────────────────────────────────────────────────────
  'B6_E190':'N503VJ',
  // ── United extras ─────────────────────────────────────────────────────────
  'UA_B38M':'N37290','UA_E175':'N902FJ',
  // ── American extras ───────────────────────────────────────────────────────
  'AA_B38M':'N915AN',
  // ── Southwest extras ──────────────────────────────────────────────────────
  'WN_B38M':'N8329B',
  // ── Regional connectors ───────────────────────────────────────────────────
  'OH_CRJ9':'N148SY',
  'OO_CRJ7':'N703SK',
  '9E_CRJ9':'N552NN',
  'QX_DH8D':'N620QX',
  // ── Cargo ─────────────────────────────────────────────────────────────────
  '5X_B748':'N127UP',
  '5X_A306':'N263UP',
  'FX_B763':'N461FE',
  'FX_MD11':'N615FE',
  'FX_B789':'N809FD',
  '5Y_B744':'N403KZ',
  '3O_B738':'N901AR',
};

// ── ICAO type → Wikipedia article title (for type-based photo fallback) ───────
const TYPE_TO_WIKI = {
  'A306':'Airbus_A300','A30B':'Airbus_A300','A310':'Airbus_A310',
  'A318':'Airbus_A318','A319':'Airbus_A319','A320':'Airbus_A320',
  'A321':'Airbus_A321','A20N':'Airbus_A320neo_family','A21N':'Airbus_A320neo_family',
  'A19N':'Airbus_A320neo_family','A332':'Airbus_A330','A333':'Airbus_A330',
  'A338':'Airbus_A330neo','A339':'Airbus_A330neo',
  'A342':'Airbus_A340','A343':'Airbus_A340','A345':'Airbus_A340','A346':'Airbus_A340',
  'A359':'Airbus_A350','A35K':'Airbus_A350','A388':'Airbus_A380',
  'B712':'Boeing_717','B732':'Boeing_737','B733':'Boeing_737',
  'B734':'Boeing_737','B735':'Boeing_737','B736':'Boeing_737',
  'B737':'Boeing_737','B738':'Boeing_737_Next_Generation',
  'B739':'Boeing_737_Next_Generation','B37M':'Boeing_737_MAX',
  'B38M':'Boeing_737_MAX','B39M':'Boeing_737_MAX','B3XM':'Boeing_737_MAX',
  'B741':'Boeing_747','B742':'Boeing_747','B743':'Boeing_747',
  'B744':'Boeing_747-400','B748':'Boeing_747-8','B74S':'Boeing_747SP',
  'B752':'Boeing_757','B753':'Boeing_757','B762':'Boeing_767',
  'B763':'Boeing_767','B764':'Boeing_767','B772':'Boeing_777',
  'B773':'Boeing_777','B77L':'Boeing_777','B77W':'Boeing_777',
  'B778':'Boeing_777X','B779':'Boeing_777X',
  'B788':'Boeing_787_Dreamliner','B789':'Boeing_787_Dreamliner',
  'B78X':'Boeing_787_Dreamliner',
  'C172':'Cessna_172','C208':'Cessna_208_Caravan','C25A':'Cessna_Citation',
  'CRJ1':'Bombardier_CRJ100','CRJ2':'Bombardier_CRJ200',
  'CRJ7':'Bombardier_CRJ700','CRJ9':'Bombardier_CRJ900',
  'CRJX':'Bombardier_CRJ1000','E135':'Embraer_ERJ_135',
  'E145':'Embraer_ERJ_145','E170':'Embraer_170','E175':'Embraer_175',
  'E190':'Embraer_190','E195':'Embraer_195',
  'E75L':'Embraer_175','E75S':'Embraer_175',
  'AT45':'ATR_42','AT72':'ATR_72','AT76':'ATR_72',
  'DH8A':'De_Havilland_Canada_Dash_8','DH8D':'De_Havilland_Canada_Dash_8',
  'MD11':'McDonnell_Douglas_MD-11','MD82':'McDonnell_Douglas_MD-80',
  'MD83':'McDonnell_Douglas_MD-80','MD88':'McDonnell_Douglas_MD-80',
  'DC10':'McDonnell_Douglas_DC-10',
  'F100':'Fokker_100','GLF4':'Gulfstream_IV','GLF5':'Gulfstream_V',
  'GLF6':'Gulfstream_G650','PC12':'Pilatus_PC-12',
};

// ── Planespotters photo proxy ─────────────────────────────────────────────────
async function fetchPlanespottersReg(reg) {
  const cacheKey = `acphoto:${reg}`;
  const cached = cacheGet(cacheKey);
  if (cached) return cached;
  try {
    const r = await fetch(`https://api.planespotters.net/pub/photos/reg/${encodeURIComponent(reg)}`, {
      headers: { 'User-Agent': 'SkyNav/1.0 (+mailto:westonkoenig8@gmail.com)' }
    });
    if (!r.ok) return null;
    const data = await r.json();
    const photo = data.photos?.[0];
    if (!photo) return null;
    const result = { src: photo.thumbnail_large?.src || photo.thumbnail?.src, photographer: photo.photographer, source: 'planespotters' };
    cacheSet(cacheKey, result, 24 * 60 * 60_000);
    return result;
  } catch { return null; }
}

app.get('/api/acphoto', async (req, res) => {
  const { reg, airline, type } = req.query;

  // 1. Real tail number — exact aircraft photo
  if (reg) {
    const photo = await fetchPlanespottersReg(reg);
    if (photo) return res.json(photo);
  }

  // 2. VATSIM: airline IATA + ICAO type → curated registration lookup
  if (airline && type) {
    const icao = type.split('/')[0].trim().toUpperCase().slice(0, 4);
    const lookupReg = AIRLINE_TYPE_REG[`${airline.toUpperCase()}_${icao}`];
    if (lookupReg) {
      const photo = await fetchPlanespottersReg(lookupReg);
      if (photo) return res.json(photo);
    }
  }

  res.json({ src: null });
});

app.get('/api/tracon', (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(path.join(__dirname, 'tracon.geojson'));
});

// Cache stats JSON
app.get('/api/cache-stats', (req, res) => {
  const now = Date.now();
  const upSecs = Math.floor((now - serverStart) / 1000);
  const entries = [...apiCache.entries()]
    .sort((a, b) => b[1].expiresAt - a[1].expiresAt)
    .map(([k, v]) => ({ key: k, expiresIn: Math.round((v.expiresAt - now) / 1000) + 's' }));
  res.json({ callLog, cacheSize: apiCache.size, uptimeSeconds: upSecs, entries });
});

// Cache dashboard HTML
app.get('/dashboard', (req, res) => {
  const now = Date.now();
  const upSecs = Math.floor((now - serverStart) / 1000);
  const uptimeStr = `${Math.floor(upSecs/3600)}h ${Math.floor((upSecs%3600)/60)}m ${upSecs%60}s`;

  function pct(h, m) { const t = h + m; return t === 0 ? 0 : +((h / t) * 100).toFixed(1); }
  function pctStr(h, m) { const v = pct(h, m); return v === 0 && (h + m) === 0 ? '—' : v + '%'; }

  const cl = callLog;
  const totalAero = cl.flight.misses + cl.board.misses;
  const totalSaved = cl.flight.hits + cl.board.hits;

  // OpenSky credit status for the dashboard KPI
  const osBlocked   = now < openskyBlockedUntil;
  const osRetryMin  = osBlocked ? Math.ceil((openskyBlockedUntil - now) / 60000) : 0;
  const osCredits   = openskyCreditsRemaining;
  const osColor     = osBlocked ? 'var(--red)'
                    : osCredits == null ? 'var(--muted)'
                    : osCredits < 200 ? 'var(--red)'
                    : osCredits < 1000 ? 'var(--gold)' : 'var(--green)';
  const osVal       = osCredits == null ? '—' : osCredits.toLocaleString();
  const osSub       = osBlocked ? `⚠ rate-limited · retry ~${osRetryMin}m`
                    : osCredits == null ? 'no calls yet this session'
                    : `of ~4,000/day remaining`;

  function ring(h, m, color) {
    const v = pct(h, m);
    const r = 28, circ = 2 * Math.PI * r;
    const dash = (v / 100) * circ;
    return `<svg width="72" height="72" viewBox="0 0 72 72">
      <circle cx="36" cy="36" r="${r}" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="5"/>
      <circle cx="36" cy="36" r="${r}" fill="none" stroke="${color}" stroke-width="5"
        stroke-dasharray="${dash} ${circ}" stroke-dashoffset="${circ * 0.25}"
        stroke-linecap="round" style="transition:stroke-dasharray 0.8s ease"/>
      <text x="36" y="40" text-anchor="middle" fill="${color}" font-size="13" font-weight="700"
        font-family="-apple-system,sans-serif">${(h + m) === 0 ? '—' : v + '%'}</text>
    </svg>`;
  }

  const cacheEntries = [...apiCache.entries()]
    .sort((a, b) => b[1].expiresAt - a[1].expiresAt);

  const entryRows = cacheEntries.map(([k, v]) => {
    const secsLeft = Math.round((v.expiresAt - now) / 1000);
    const maxSec = k.startsWith('flight:') ? TTL.FLIGHT/1000 : TTL.BOARD/1000;
    const pctLeft = Math.max(0, Math.min(100, (secsLeft / maxSec) * 100));
    const type = k.startsWith('flight:') ? 'flight' : k.startsWith('dep:') ? 'dep' : k.startsWith('arr:') ? 'arr' : 'other';
    const typeColor = type === 'flight' ? '#4A9EFF' : type === 'dep' ? '#34C759' : type === 'arr' ? '#FF9F0A' : '#BF5AF2';
    return `<tr>
      <td><span class="tag" style="background:${typeColor}22;color:${typeColor}">${type}</span></td>
      <td class="mono">${k}</td>
      <td>
        <div class="ttl-row"><span class="${secsLeft < 60 ? 'warn' : ''}">${secsLeft}s</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pctLeft}%;background:${typeColor}"></div></div>
      </td>
    </tr>`;
  }).join('');

  res.setHeader('Content-Type', 'text/html');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkyNav Dashboard</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#080810;--surface:rgba(255,255,255,0.04);--border:rgba(255,255,255,0.07);
  --blue:#4A9EFF;--green:#34C759;--gold:#FF9F0A;--red:#FF453A;--purple:#BF5AF2;
  --text:rgba(255,255,255,0.92);--muted:rgba(255,255,255,0.4);--subtle:rgba(255,255,255,0.15);
}
html{background:var(--bg)}
body{
  font-family:'Inter',system-ui,sans-serif;background:var(--bg);color:var(--text);
  min-height:100vh;-webkit-font-smoothing:antialiased;
  background-image:
    radial-gradient(ellipse 60% 40% at 20% 0%,rgba(74,158,255,0.07) 0%,transparent 70%),
    radial-gradient(ellipse 40% 30% at 80% 100%,rgba(52,199,89,0.05) 0%,transparent 70%);
}

/* ── Header ── */
header{
  display:flex;align-items:center;gap:16px;
  padding:24px 36px;
  border-bottom:1px solid var(--border);
  background:rgba(8,8,16,0.8);
  backdrop-filter:blur(20px);
  position:sticky;top:0;z-index:10;
}
.logo-wrap{
  width:40px;height:40px;border-radius:12px;
  background:linear-gradient(135deg,#4A9EFF 0%,#1A6FD4 100%);
  display:flex;align-items:center;justify-content:center;
  box-shadow:0 4px 16px rgba(74,158,255,0.35);font-size:20px;flex-shrink:0;
}
.brand{font-size:18px;font-weight:800;letter-spacing:-0.5px}
.brand span{color:var(--blue)}
.header-right{margin-left:auto;display:flex;align-items:center;gap:20px}
.live-dot{width:7px;height:7px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px var(--green);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.4}}
.uptime-badge{
  font-size:12px;color:var(--muted);
  background:var(--surface);border:1px solid var(--border);
  border-radius:20px;padding:5px 12px;display:flex;align-items:center;gap:7px;
}
.refresh-note{font-size:11px;color:rgba(255,255,255,0.25)}

/* ── Layout ── */
main{padding:32px 36px;max-width:1400px;margin:0 auto}

/* ── Top KPI strip ── */
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:28px}
.kpi{
  background:var(--surface);border:1px solid var(--border);border-radius:18px;
  padding:20px 22px;position:relative;overflow:hidden;
  transition:transform 0.2s,border-color 0.2s;
}
.kpi:hover{transform:translateY(-2px);border-color:rgba(255,255,255,0.12)}
.kpi::before{
  content:'';position:absolute;inset:0;
  background:var(--glow-color,transparent);opacity:0.04;pointer-events:none;
  border-radius:inherit;
}
.kpi-label{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.6px;color:var(--muted);margin-bottom:10px}
.kpi-val{font-size:36px;font-weight:800;letter-spacing:-1.5px;line-height:1;color:var(--accent,var(--text))}
.kpi-sub{font-size:12px;color:var(--muted);margin-top:6px}
.kpi-icon{position:absolute;right:18px;top:18px;font-size:22px;opacity:0.12}

/* ── Two-column layout ── */
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:28px}
@media(max-width:900px){.cols{grid-template-columns:1fr}}

/* ── Cards ── */
.card{
  background:var(--surface);border:1px solid var(--border);border-radius:20px;overflow:hidden;
}
.card-header{
  padding:18px 22px 14px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;
}
.card-title{font-size:13px;font-weight:700;letter-spacing:0.1px}
.card-badge{font-size:11px;font-weight:600;padding:3px 9px;border-radius:10px}

/* ── Ring charts row ── */
.rings-row{display:flex;align-items:center;justify-content:space-around;padding:22px 18px 18px}
.ring-item{display:flex;flex-direction:column;align-items:center;gap:6px}
.ring-label{font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:0.4px}
.ring-sub{font-size:11px;color:rgba(255,255,255,0.3);text-align:center}

/* ── Endpoint table ── */
.ep-table{width:100%;border-collapse:collapse;font-size:12.5px}
.ep-table th{
  padding:10px 16px;font-size:10.5px;font-weight:600;text-transform:uppercase;
  letter-spacing:0.5px;color:var(--muted);border-bottom:1px solid var(--border);text-align:left;
}
.ep-table td{padding:11px 16px;border-bottom:1px solid rgba(255,255,255,0.03);vertical-align:middle}
.ep-table tr:last-child td{border-bottom:none}
.ep-table tr:hover td{background:rgba(255,255,255,0.02)}
.mono{font-family:'SF Mono',ui-monospace,monospace;font-size:11.5px;color:rgba(255,255,255,0.6)}
.num-green{color:var(--green);font-weight:600}
.num-red{color:var(--red);font-weight:600}
.pill{display:inline-flex;align-items:center;gap:4px;padding:3px 8px;border-radius:8px;font-size:11px;font-weight:600}
.pill-free{background:rgba(52,199,89,0.12);color:var(--green)}
.pill-paid{background:rgba(74,158,255,0.12);color:var(--blue)}
.hit-bar-track{height:3px;background:rgba(255,255,255,0.06);border-radius:2px;width:80px;margin-top:4px}
.hit-bar-fill{height:3px;background:var(--green);border-radius:2px;transition:width 0.6s}

/* ── Cache entries ── */
.cache-card .card-header{gap:10px}
.cache-count{font-size:11px;color:var(--muted);background:rgba(255,255,255,0.06);border-radius:10px;padding:2px 8px}
.ce-table{width:100%;border-collapse:collapse;font-size:12px}
.ce-table th{padding:9px 16px;font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;color:var(--muted);border-bottom:1px solid var(--border);text-align:left}
.ce-table td{padding:9px 16px;border-bottom:1px solid rgba(255,255,255,0.025);vertical-align:middle}
.ce-table tr:last-child td{border-bottom:none}
.ce-table tr:hover td{background:rgba(255,255,255,0.02)}
.tag{display:inline-block;padding:2px 7px;border-radius:6px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.3px}
.ttl-row{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)}
.ttl-row .warn{color:var(--gold)}
.bar-track{width:100px;height:3px;background:rgba(255,255,255,0.06);border-radius:2px;margin-top:4px}
.bar-fill{height:3px;border-radius:2px;transition:width 0.6s}
.empty-state{padding:40px 24px;text-align:center;color:var(--muted);font-size:13px}
.empty-state .icon{font-size:32px;margin-bottom:10px;opacity:0.4}

/* ── Footer ── */
footer{padding:24px 36px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;font-size:12px;color:rgba(255,255,255,0.25)}
</style>
</head>
<body>

<header>
  <div class="logo-wrap">✈</div>
  <div>
    <div class="brand">Sky<span>Nav</span></div>
  </div>
  <div class="header-right">
    <div class="uptime-badge">
      <div class="live-dot"></div>
      Uptime: ${uptimeStr}
    </div>
    <span class="refresh-note">Auto-refreshes every 10s</span>
  </div>
</header>

<main>

  <!-- KPI strip -->
  <div class="kpi-grid">
    <div class="kpi" style="--accent:var(--blue);--glow-color:var(--blue)">
      <div class="kpi-icon">🗄️</div>
      <div class="kpi-label">Cache entries</div>
      <div class="kpi-val">${apiCache.size}</div>
      <div class="kpi-sub">of 2,000 max</div>
    </div>
    <div class="kpi" style="--accent:var(--green);--glow-color:var(--green)">
      <div class="kpi-icon">💚</div>
      <div class="kpi-label">API calls saved</div>
      <div class="kpi-val">${totalSaved}</div>
      <div class="kpi-sub">served from cache</div>
    </div>
    <div class="kpi" style="--accent:${totalAero > 100 ? 'var(--gold)' : 'var(--blue)'};--glow-color:${totalAero > 100 ? 'var(--gold)' : 'var(--blue)'}">
      <div class="kpi-icon">📡</div>
      <div class="kpi-label">AeroAPI calls</div>
      <div class="kpi-val">${totalAero}</div>
      <div class="kpi-sub">actual upstream calls</div>
    </div>
    <div class="kpi" style="--accent:var(--green);--glow-color:var(--green)">
      <div class="kpi-icon">🛫</div>
      <div class="kpi-label">Live map polls</div>
      <div class="kpi-val">${cl.live.hits}</div>
      <div class="kpi-sub">OpenSky — viewport-bounded</div>
    </div>
    <div class="kpi" style="--accent:${osColor};--glow-color:${osColor}">
      <div class="kpi-icon">🪙</div>
      <div class="kpi-label">OpenSky credits</div>
      <div class="kpi-val" style="color:${osColor}">${osVal}</div>
      <div class="kpi-sub">${osSub}</div>
    </div>
    <div class="kpi" style="--accent:var(--purple);--glow-color:var(--purple)">
      <div class="kpi-icon">🌤️</div>
      <div class="kpi-label">Weather requests</div>
      <div class="kpi-val">${cl.weather.hits + cl.weather.misses}</div>
      <div class="kpi-sub">aviationweather.gov — free</div>
    </div>
  </div>

  <!-- Hit rate rings + endpoint table -->
  <div class="cols">

    <!-- Hit rate rings -->
    <div class="card">
      <div class="card-header">
        <span class="card-title">Cache Hit Rates</span>
        <span class="card-badge" style="background:rgba(52,199,89,0.12);color:var(--green)">AeroAPI protection</span>
      </div>
      <div class="rings-row">
        <div class="ring-item">
          ${ring(cl.flight.hits, cl.flight.misses, '#4A9EFF')}
          <div class="ring-label">Flights</div>
          <div class="ring-sub">${cl.flight.hits}h · ${cl.flight.misses}m</div>
        </div>
        <div class="ring-item">
          ${ring(cl.board.hits, cl.board.misses, '#34C759')}
          <div class="ring-label">Boards</div>
          <div class="ring-sub">${cl.board.hits}h · ${cl.board.misses}m</div>
        </div>
        <div class="ring-item">
          ${ring(cl.weather.hits, cl.weather.misses, '#BF5AF2')}
          <div class="ring-label">Weather</div>
          <div class="ring-sub">${cl.weather.hits}h · ${cl.weather.misses}m</div>
        </div>
      </div>
    </div>

    <!-- Endpoint table -->
    <div class="card">
      <div class="card-header">
        <span class="card-title">Endpoints</span>
      </div>
      <table class="ep-table">
        <tr><th>Route</th><th>TTL</th><th>Hits</th><th>Miss</th><th>Cost</th></tr>
        <tr>
          <td class="mono">/flights/:ident</td>
          <td style="color:var(--muted)">${TTL.FLIGHT/60000}m</td>
          <td class="num-green">${cl.flight.hits}</td>
          <td class="num-red">${cl.flight.misses}</td>
          <td><span class="pill pill-paid">AeroAPI</span></td>
        </tr>
        <tr>
          <td class="mono">/airports/:code/dep</td>
          <td style="color:var(--muted)">${TTL.BOARD/60000}m</td>
          <td class="num-green">${cl.board.hits}</td>
          <td class="num-red">${cl.board.misses}</td>
          <td><span class="pill pill-paid">AeroAPI</span></td>
        </tr>
        <tr>
          <td class="mono">/airports/:code/arr</td>
          <td style="color:var(--muted)">${TTL.BOARD/60000}m</td>
          <td class="num-green">${cl.board.hits}</td>
          <td class="num-red">${cl.board.misses}</td>
          <td><span class="pill pill-paid">AeroAPI</span></td>
        </tr>
        <tr>
          <td class="mono">/airports/:code/weather</td>
          <td style="color:var(--muted)">${TTL.WEATHER/1000}s</td>
          <td class="num-green">${cl.weather.hits}</td>
          <td style="color:var(--muted)">${cl.weather.misses}</td>
          <td><span class="pill pill-free">Free</span></td>
        </tr>
        <tr>
          <td class="mono">/live (OpenSky)</td>
          <td style="color:var(--muted)">32s</td>
          <td class="num-green">${cl.live.hits}</td>
          <td style="color:var(--muted)">—</td>
          <td><span class="pill pill-free">Free</span></td>
        </tr>
      </table>
    </div>

  </div>

  <!-- Cache entries -->
  <div class="card cache-card">
    <div class="card-header">
      <span class="card-title">Live Cache Entries</span>
      <span class="cache-count">${apiCache.size} entries</span>
    </div>
    ${apiCache.size === 0
      ? `<div class="empty-state"><div class="icon">🗄️</div>No entries yet — use the app to see the cache fill up.</div>`
      : `<table class="ce-table">
          <tr><th>Type</th><th>Key</th><th>TTL remaining</th></tr>
          ${entryRows}
        </table>`
    }
  </div>

</main>

<footer>
  <span>SkyNav Cache Dashboard</span>
  <span>Refreshes every 10s &nbsp;·&nbsp; <a href="/api/cache-stats" style="color:inherit;opacity:0.6">JSON</a></span>
</footer>

<meta http-equiv="refresh" content="10">
</body>
</html>`);
});

// Health check
app.get('/api/status', (req, res) => {
  res.json({ ok: true, keyConfigured: AEROAPI_KEY !== 'YOUR_AEROAPI_KEY_HERE', cacheSize: apiCache.size });
});

app.listen(PORT, () => {
  console.log(`\n  SkyNav Web  →  http://localhost:${PORT}\n`);
  if (AEROAPI_KEY === 'YOUR_AEROAPI_KEY_HERE') {
    console.log('  ⚠  Set your AeroAPI key: AEROAPI_KEY=your_key node server.js\n');
  }
});
