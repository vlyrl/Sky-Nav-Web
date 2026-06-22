# SkyNav ✈️

A premium browser-based flight tracker — live aircraft, airport boards, weather overlays, and a
FlightRadar24-style detail panel. Vanilla HTML/CSS/JS frontend + a Node/Express backend proxy.
**No build step.** The whole app is two files: `index.html` and `server.js`.

## Features

- **Live map** — real-world traffic via OpenSky (OAuth2, viewport-bounded to save credits) or the
  free **VATSIM** flight-sim network.
- **Aircraft detail panel** — click any plane for photo, route, live phase (climb/cruise/descent vs.
  filed altitude), vertical speed, squawk, distance/time remaining, gates, and delays.
- **Airport boards** — live departures/arrivals with METAR weather and LiveATC links.
- **Weather overlays** — radar (RainViewer), clouds + wind (OpenWeatherMap).
- **Emergency squawk alerts** — toast + chime when an aircraft squawks 7700/7600/7500; click to track.
- **Accounts** — email/password login (scrypt-hashed, no third-party).
- **Tubelight nav + floating action menu** — premium iOS-style UI.
- **Cost-aware** — heavy server-side caching; OpenSky auto-falls back to VATSIM when credits run low.

## Quick start

```bash
git clone <your-repo-url>
cd "New website"
npm install
cp .env.example .env     # fill in your API keys (all optional — app degrades gracefully)
node server.js           # → http://localhost:3000
```

Open <http://localhost:3000>. The cache/credits dashboard is at <http://localhost:3000/dashboard>.

## Configuration

All secrets live in `.env` (gitignored). Copy `.env.example` and fill in what you have:

| Variable | Required for | Where to get it |
|----------|-------------|-----------------|
| `AEROAPI_KEY` | Flight details, airport boards | [FlightAware AeroAPI](https://www.flightaware.com/aeroapi/) (paid) |
| `OPENSKY_CLIENT_ID` / `OPENSKY_CLIENT_SECRET` | Real-world live map | [OpenSky](https://opensky-network.org) → Account → API Clients (free) |
| `OWM_KEY` | Wind + cloud overlays | [OpenWeatherMap](https://openweathermap.org/api) (free tier; ~2h to activate) |
| `AUTH_SECRET` | Login token signing | Any long random string |

Missing a key? That feature degrades gracefully — OpenSky falls back to VATSIM, OWM tiles 401, AeroAPI
returns empty. **VATSIM mode needs no keys at all**, so you can run the whole app for free.

## Tech notes

- Single-page vanilla frontend (Leaflet.js map, inline CSS/JS) — no framework, no bundler.
- Express backend proxies all keyed APIs so secrets never reach the browser.
- Shared in-memory cache across all users; in-flight request dedup.
- See [CLAUDE.md](CLAUDE.md) for full architecture, routes, and gotchas.

## Security

- `.env` and `users.json` (password hashes) are gitignored — **never commit them**.
- Set a strong `AUTH_SECRET` in production (env var) so login tokens can't be forged.
- All API keys are server-side only; the frontend never sees them.
