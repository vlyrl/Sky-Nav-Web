# SkyNav — Premium Browser Flight Tracker

## Project Overview

SkyNav is a single-page, premium browser-based flight tracker built with vanilla HTML/CSS/JS and a Node.js/Express backend proxy. All code lives in two files — the entire app is self-contained with no build step.

**Goal:** Look and feel like a premium aviation app (dark theme, glass effects, smooth animations) while minimizing API costs.

## Architecture

```
index.html          — Entire frontend: HTML + CSS + JS inline (~5000 lines)
server.js           — Express backend proxy, caching, auth (~900 lines)
tracon.geojson      — 1.5 MB merged TRACON airspace boundaries (1,264 areas)
package.json        — express, cors, node-fetch
.env                — secrets (GITIGNORED — see .env.example)
users.json          — auth accounts, password hashes (GITIGNORED, created on first signup)
```

**Local setup:**
```bash
cd "New website"
npm install
cp .env.example .env      # then fill in your keys (see Data Sources below)
node server.js            # → http://localhost:3000
```

`server.js` loads `.env` via a tiny built-in loader (no dotenv dependency). All secrets
come from `process.env`; nothing is hardcoded. If `.env` is missing, paid features just
degrade (OpenSky → falls back to VATSIM, OWM tiles → 401, AeroAPI → empty).

## Data Sources & API Keys

All secrets live in `.env` (gitignored). Get your own keys for each:

| Source | Cost | Used For | .env var(s) |
|--------|------|----------|-------------|
| **AeroAPI (FlightAware)** | ~$0.005/call | Flight details, airport dep/arr boards | `AEROAPI_KEY` |
| **OpenSky Network** | Free (OAuth2, ~4000 credits/day) | Real-world live positions (viewport-bounded, ~1 credit/call) | `OPENSKY_CLIENT_ID`, `OPENSKY_CLIENT_SECRET` (opensky-network.org → Account → API Clients) |
| **VATSIM** | Free | Simulated live traffic | No key — public `data.vatsim.net/v3/vatsim-data.json` |
| **aviationweather.gov** | Free | Airport METAR weather | No key needed |
| **RainViewer** | Free | Radar precipitation tiles | No key — public API (satellite/clouds feed was discontinued) |
| **OpenWeatherMap** | Free tier | Wind + Clouds overlay tiles (`wind_new`, `clouds_new`) | `OWM_KEY` (new keys take ~2h to activate) |
| **Auth (local)** | Free | Login token signing | `AUTH_SECRET` (any long random string) |

**CRITICAL SECURITY RULES:**
- API keys must NEVER appear in index.html. All paid/keyed calls go through server.js proxy routes.
- Secrets live in `.env` ONLY — never hardcode them. `.env` and `users.json` are gitignored; never commit them.
- OWM tiles proxy through `/api/owm-tile/:layer/...` (layer allowlisted). `users.json` is blocked from static serving (403).

## Server-Side Caching

All API responses are cached in a shared in-memory Map (max 2000 entries, evicts oldest 200 when full). Every connected user benefits from the same cache — if user A loads JFK departures, user B gets it from cache.

```
TTL.FLIGHT  = 10 min    — flight detail (AeroAPI, costs money)
TTL.BOARD   = 10 min    — dep/arr boards (AeroAPI, costs money)
TTL.WEATHER = 1 min     — METAR (aviationweather.gov, free)
TTL.OPENSKY = 60 sec    — live positions (OpenSky); cached per 1° viewport box
                          OpenSky calls are now viewport-bounded (lamin/lomin/lamax/lomax)
                          → ~1–2 credits/call vs 4 for global. Credit guard auto-falls
                          back to VATSIM on 429 or when X-Rate-Limit-Remaining < 200.
VATSIM      = 15 sec    — VATSIM pilots (free)
```

In-flight request dedup: if 50 users request the same flight simultaneously, only one upstream call is made.

**Dashboard:** http://localhost:3000/dashboard — shows cache stats, hit rates, API call counts.

## VATSIM Mode

Toggle the 🎮 VATSIM button on the floating map bar. When active:
- **Zero AeroAPI calls** — the entire app switches to VATSIM data
- Live map → VATSIM pilots (~800-1000 online)
- Search → filters VATSIM callsigns in-memory
- Airport boards → built from VATSIM flight plans (dep/arr ICAO codes)
- Click a plane → shows VATSIM detail (pilot name, CID, filed route, aircraft)
- Hover tooltip → pulls route from in-memory VATSIM store (no API call)
- Weather still works (aviationweather.gov is always free)

Each VATSIM pilot gets `fa_flight_id: "VATSIM-{cid}"` so the live layer can key them. Altitude is converted to hundreds of feet to match OpenSky convention.

## Frontend Structure (index.html)

### Layout
- **Sidebar** (left, collapsible): search bar, tabs (Flight / Airport / Airline / Live / Layers), detail panels
- **Map** (right, fills remaining space): Leaflet.js with CartoDB dark tiles
- **Floating overlays on map:** flight info card (top-right), UTC/local clock (bottom-right), reset button (bottom-left), live counter (bottom-right), layers bar (bottom-center), VATSIM badge (top-center when active)

### Tabs
1. **Flight** — search by flight number, shows detail panel with dep/arr times, gates, position, progress bar
2. **Airport** — departure/arrival boards with weather, time offset controls
3. **Airline** — filters live map planes by airline IATA/ICAO code
4. **Live** — scrollable list of airborne planes in current viewport
5. **Layers** — TRACON search, toggle controls (also accessible via floating map bar)

### Key Frontend Systems

**Search (`unifiedSearch`):** Detects input type automatically:
- 2-letter IATA → airline mode
- 3-letter code → airport board
- 4-letter ICAO → airport board
- N-number pattern → tail search
- Everything else → flight number search
- In VATSIM mode: searches `vatsimFlights` array in-memory instead of AeroAPI

**Aircraft Icons (`makeAcIcon`):** SVG silhouettes rendered in `L.divIcon`:
- `acType()` classifies by altitude: wide-body (≥350), narrow-body (≥150), regional, ground
- At zoom ≥ 9: shows callsign label chip with airline logo
- Tracked/selected plane: gold color, always visible regardless of filters

**Live Layer (`renderLiveLayer`):** 
- Keys planes by `fa_flight_id` (critical — without this, planes overwrite each other)
- Position null check uses `== null` (not falsy check) to handle lat/lon `0`
- OpenSky mode: filters by altitude threshold per zoom level, caps at 200-500 planes
- VATSIM mode: shows ALL pilots, no filtering, no caps

**Clock:** Dual UTC/local toggle. Click cycles modes. Uses `e.stopPropagation()` to prevent map click handler from firing.

**Weather:** Collapsible pill in airport board. Data always from aviationweather.gov (free). Shows temp, wind, visibility, humidity, altimeter, dew point, raw METAR.

**Tutorial:** First-time splash screen with step-by-step highlights. Stored in `localStorage` key `skynav_tutorial_done_v1`.

### Map Layers (floating bar at bottom of map)
- **VATSIM** — switches entire app to VATSIM data source
- **TRACON** — GeoJSON airspace boundaries, dashed blue outlines, click to zoom, searchable
- **Radar** — RainViewer precipitation tiles (uses `frame.path` from API, NOT `frame.time`)
- **Clouds** — RainViewer satellite infrared (fetches `data.satellite.infrared` frames)
- **Wind** — OpenWeatherMap wind tiles proxied through `/api/wind-tile/` to hide key

### CSS Design Language
- Dark theme: `--bg: #0D0D12`, glass effects with `backdrop-filter: blur()`
- Accent blue: `#4A9EFF`, green: `#34C759`, gold: `#FFD60A`, red: `#FF453A`
- Font: `-apple-system, BlinkMacSystemFont, 'SF Pro Display'`
- Cards use `var(--glass-bg)` with blur and border
- Transitions on all interactive elements (0.15s-0.3s)

## Server Routes

```
GET  /                              → serves index.html (no-cache, always fresh)
GET  /api/live                      → OpenSky live positions (OAuth2, viewport-bounded)
GET  /api/vatsim                    → VATSIM pilots (optional bbox filter)
GET  /api/flights/:ident            → AeroAPI flight lookup (cached 10min)
GET  /api/airports/:code/departures → AeroAPI departures (cached 10min)
GET  /api/airports/:code/arrivals   → AeroAPI arrivals (cached 10min)
GET  /api/airports/:code/weather    → aviationweather.gov METAR (cached 1min)
GET  /api/acphoto                   → planespotters.net aircraft photo (by reg, or airline+type lookup)
GET  /api/owm-tile/:layer/:z/:x/:y.png → OWM tile proxy (clouds_new/wind_new, layer-allowlisted)
GET  /api/wind-tile/:z/:x/:y.png    → back-compat alias → owm wind_new
GET  /api/tracon                    → tracon.geojson (cached 24h browser-side)
GET  /api/cache-stats               → JSON cache diagnostics
GET  /dashboard                     → HTML cache dashboard (+ OpenSky credits KPI)
POST /api/auth/register             → create account {email,password,name} → {token,user}
POST /api/auth/login                → {email,password} → {token,user}
GET  /api/auth/me                   → current user (Authorization: Bearer <token>)
```

## Key Features (added beyond the original)

- **Auth / login** — self-contained email/password accounts. scrypt-hashed passwords + per-user
  salt in `users.json`; stateless HMAC-signed tokens (`AUTH_SECRET`, 30-day TTL). Frontend stores
  token in `localStorage` (`skynav_token`), restores session on load. Login lives in the FAB menu.
- **Floating action menu (FAB)** — top-left `+` trigger expands a staggered stack: Settings, Login,
  Dashboard, Tour. Replaced the old standalone settings gear.
- **Tubelight nav bar** — the bottom-center layer toggles (VATSIM/TRACON/Radar/Clouds/Wind). Each
  active layer lights a colored glowing "tubelight" bar (CSS port of a framer-motion component).
  VATSIM button uses an inline green globe logo, not an emoji.
- **Aircraft detail panel** (`showAcDetailPanel`) — FR24-style slide-in on plane click; photo from
  planespotters, grouped live-data rows (vertical speed, squawk, filed alt, position, data age,
  distance/time remaining, gates, delays).
- **Flight phase** (`getFlightPhase`) — CLIMBING/CRUISING/DESCENDING/GROUND from real vertical rate
  (OpenSky `vertical_rate` m/s → fpm) compared against **filed cruise altitude** (`filed_altitude` /
  VATSIM `cruise_alt`). Altitude is hundreds-of-feet across ALL sources → always `×100` for display.
- **Emergency squawk alerts** — scans live data for 7700/7600/7500, fires a toast (+ optional chime),
  click to track. Settings-gated. Emergency aircraft are always rendered.
- **Settings modal** — toggles for squawk alerts, sound, flight-update toasts, follow mode, LiveATC.
- **OpenSky credit safety** — OAuth2 token cache, viewport-bounded calls (~1 credit each), 60s
  per-bbox cache, credit guard that auto-falls back to VATSIM on 429 / low credits.

## Common Bugs & Their Fixes (Reference)

- **Logo disappears on hover:** `prefetchFlightInfo` must rebuild tooltip WITH `logoFromCallsign()`, not just text
- **Clock click zooms to JFK:** Use `renderBoard()` not `loadBoard()` in `toggleTimeMode`, add `e.stopPropagation()` on clock click
- **Planes don't render:** Check `fa_flight_id` exists on data objects (used as Map key in `liveLayer`). Check position null guard uses `== null` not falsy
- **`??? → ???` route:** Origin/destination objects must have `code_iata` and `code` fields, not `iata`/`icao`
- **RainViewer radar not loading:** Must use `frame.path` (e.g. `/v2/radar/123456`) not `frame.time` (integer) in tile URL
- **Clouds not loading:** Must fetch `data.satellite.infrared` array from RainViewer API, not hardcoded URL

## User Preferences

- Do NOT use computer-use tools (lags the machine)
- The user grants blanket permission for file edits during sessions — just make changes directly
- Keep the app as a single index.html + server.js — no framework, no build step, no splitting into components
- Premium look and feel is important — smooth animations, glass effects, dark theme
- Minimize AeroAPI costs — use free alternatives wherever possible
- VATSIM mode exists for testing without spending money on AeroAPI
