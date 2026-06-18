# Next.js Auto-SOC Proxy

A lightweight, self-hosted **SOC (Security Operations Center)** for any **Next.js
15 (App Router)** app. It lives entirely in `middleware.ts` plus a few internal
API routes — no external WAF, no extra infrastructure beyond MongoDB and a
Discord webhook.

It watches every incoming request, tracks per-IP behaviour, **automatically
blocks** IPs that scan or hammer your sensitive endpoints, and pushes **real-time
alerts to Discord**. Logged-in users and whitelisted IPs bypass all checks, so
real customers are never affected.

> 🤖 **Integrating this into an existing app?** Follow the
> **[AI Integration Guide](./AI_INTEGRATION_GUIDE.md)** — a step-by-step,
> agent-friendly walkthrough for dropping this SOC into any existing Next.js 15+
> (App Router) project. Hand it to an AI coding assistant, or follow it yourself.

> ⚠️ **Important — read [Limitations & production hardening](#-limitations--production-hardening) before relying on this in production.** The default tracking is in-memory and does **not** persist across serverless instances/cold starts (e.g. on Vercel). That section explains the trade-off and how to make blocking robust.

---

## ✨ Features

- **Behaviour-based auto-blocking** — rate limit, endpoint scanning, and sustained-attack detection.
- **Sensitive-path awareness** — only `/api/*` and `/admin/*` count towards a block; normal page views never get a visitor blocked.
- **Tiered response** — INFO / WARNING alerts before a block, then auto-block at the critical thresholds.
- **Real-time Discord alerts** — rich embeds with IP, severity, request count, and attacked paths.
- **Auto-expiring blocks** — MongoDB TTL index removes blocks automatically (24h / 48h / 7d by severity).
- **Auth & whitelist bypass** — authenticated (NextAuth) users and whitelisted IPs skip every check.
- **Optional honeypot** — enrich a blocked attacker's request with ISP/geo data (opt-in, see ethics note).

---

## 📸 In action

A real Discord alert fired the moment an IP was auto-blocked after probing
endpoints on a live app running this system:

![Discord alert when an IP is auto-blocked after endpoint probing](./docs/images/Discord_notification_SOC.png)

---

## 🧠 How it works

```
                         ┌─────────────────────────────────────────────┐
   Incoming request ───▶ │              middleware.ts (Edge)            │
                         │                                             │
                         │  1. static file?      → pass through        │
                         │  2. whitelisted IP?   → pass through        │
                         │  3. authenticated?    → pass through        │
                         │  4. already blocked?  → 403 Forbidden        │
                         │  5. analyzeTraffic()  → update per-IP counters
                         │  6. shouldTakeAction()→ decide: alert / block│
                         └───────────────┬─────────────────┬───────────┘
                                         │                 │
                          shouldBlock    │                 │  shouldAlert (no block)
                                         ▼                 ▼
                        POST /api/security/block-ip   POST /api/security/alert
                                 │                          │
                     ┌───────────┴───────────┐              │
                     ▼                       ▼              ▼
              MongoDB (BlockedIP)     Discord webhook   Discord webhook
              + TTL auto-expiry        (block alert)    (warning / info)
```

### The decision engine (`shouldTakeAction`)

All checks use **sensitive** requests/paths only (API + admin). Counts are over a
rolling 60-second window per IP.

| Trigger | Default threshold | Result |
|---|---|---|
| Suspicious volume | `MEDIUM_THRESHOLD` = 12 sensitive requests | 🟠 INFO alert (15 min cooldown) |
| Elevated volume | `HIGH_THRESHOLD` = 18 sensitive requests | 🔴 WARNING alert (10 min cooldown) |
| Endpoint scanning | `ENDPOINT_SCAN_THRESHOLD` = 15 distinct sensitive paths | 🚫 **AUTO-BLOCK** |
| Critical volume | `CRITICAL_THRESHOLD` = 25 sensitive requests | 🚫 **AUTO-BLOCK** |
| Sustained attack | `SUSTAINED_ATTACK_THRESHOLD` = 35 sensitive requests | 🚫 **AUTO-BLOCK** |

Tune all of these in the `AUTO_BLOCK_CONFIG` object at the top of `middleware.ts`.

### Block durations (`block-ip/route.ts`)

| Severity / reason | Duration |
|---|---|
| `critical` | 7 days |
| reason contains "scan" | 48 hours |
| everything else | 24 hours |

Blocks are stored in MongoDB and **auto-deleted** when they expire via the TTL
index on `expiresAt` in `BlockedIP.ts`.

---

## 📁 Files

```
src/
├── middleware.ts                      # Core engine: tracking, decisions, blocking
├── lib/
│   ├── mongodb.ts                     # Cached Mongoose connection
│   └── alerts.ts                      # SecurityEvent types + history + Discord helper
├── models/
│   └── BlockedIP.ts                   # Mongoose model w/ TTL auto-expiry
└── app/api/security/
    ├── block-ip/route.ts              # Persist block to MongoDB + Discord alert
    ├── alert/route.ts                 # Non-blocking Discord alert
    └── honeypot/route.ts              # OPTIONAL attacker fingerprint enrichment
```

> The Edge middleware can't use Mongoose directly, so it calls the Node API
> routes via `fetch`. That's why `NEXT_PUBLIC_BASE_URL` must point at your own
> deployment, and the routes are protected by `INTERNAL_API_SECRET`.

---

## 🚀 Installation

> 💡 Prefer a guided, copy-paste-able walkthrough (ideal for an AI assistant or
> first-time integration)? See the **[AI Integration Guide](./AI_INTEGRATION_GUIDE.md)**.
> The steps below are the condensed version.

1. **Copy the files** into your Next.js project, preserving the structure:
   - `src/middleware.ts` → your project root's `src/middleware.ts` (or `/middleware.ts` if you don't use a `src` dir — adjust imports accordingly).
   - `src/lib/*`, `src/models/*`, `src/app/api/security/*` → matching locations.

2. **Make sure the `@/*` path alias** points to `./src/*` (default in Next.js).
   Check `tsconfig.json`:
   ```json
   { "compilerOptions": { "paths": { "@/*": ["./src/*"] } } }
   ```

3. **Install dependencies** (only `mongoose` is extra; `next` you already have):
   ```bash
   npm install mongoose
   ```

4. **Set environment variables** — copy `.env.example` to `.env.local` and fill in:
   ```bash
   cp .env.example .env.local
   ```
   | Variable | Purpose |
   |---|---|
   | `MONGODB_URI` | MongoDB connection string |
   | `NEXT_PUBLIC_BASE_URL` | Public URL the middleware uses to reach its own API routes |
   | `INTERNAL_API_SECRET` | Shared secret protecting `/api/security/*` (`openssl rand -hex 32`) |
   | `DISCORD_WEBHOOK_URL` | Discord webhook for alerts |
   | `DISCORD_SECURITY_WEBHOOK` | Optional fallback webhook |

5. **Configure your IPs** in `middleware.ts`:
   - Add your own IP to `WHITELISTED_IPS` so you never block yourself.
   - Optionally pre-seed known-bad IPs in `blockedIPsCache`.

6. **Deploy.** Watch your Discord channel light up the next time someone probes
   `/api/*` or `/admin/*`.

---

## ⚙️ Configuration cheatsheet

- **What counts as sensitive?** Edit `SENSITIVE_PATH_PATTERNS` in `middleware.ts`.
- **How aggressive?** Edit `AUTO_BLOCK_CONFIG` thresholds.
- **Time window?** `windowMs` in `analyzeTraffic` (default 60s).
- **Alert spam control?** Cooldowns are the `600000` (10 min) / `900000` (15 min)
  values inside `shouldTakeAction`.
- **Block durations?** `AUTO_BLOCK_CONFIG` in `block-ip/route.ts`.
- **Auth detection?** `isAuthenticated()` reads NextAuth JWT cookies. If you use
  a different auth system, change the cookie names there.

---

## ⚠️ Limitations & production hardening

This system is intentionally simple. Know these trade-offs before depending on it:

1. **In-memory state is per-instance.** `endpointTracking`, `attackPatterns`, and
   runtime additions to `blockedIPsCache` live in the memory of a single
   serverless/edge instance. On Vercel and similar platforms:
   - Counters **reset** on every cold start and aren't shared across instances —
     an attacker hitting different instances may never reach a threshold.
   - A runtime auto-block is only enforced on the instance that made the decision.
     It's persisted to MongoDB, but the middleware **never reads blocks back** from
     MongoDB, so other instances won't enforce it until you hardcode the IP.

   **To make blocking reliable**, back it with a shared store:
   - Read the active block list from **Redis/Upstash** (or MongoDB) at the top of
     the middleware instead of the in-memory `Set`, and
   - Store the per-IP counters in that same store (atomic `INCR` with TTL is ideal).

2. **`x-forwarded-for` can be spoofed** if requests don't pass through a trusted
   proxy. On Vercel/Cloudflare the platform sets it correctly; on a raw origin,
   validate the source.

3. **IPv6 / shared NAT.** Blocking by IP can catch multiple users behind one NAT,
   or miss attackers rotating IPs. Treat it as one layer, not the whole defense.

4. **Fire-and-forget alerts.** Alert/block API calls aren't awaited in the
   middleware (to keep latency low). Under failure they're best-effort.

---

## 🍯 Honeypot & ethics

The optional `honeypot/route.ts` collects browser fingerprint + (if granted)
geolocation from a blocked attacker and reports it to Discord. **It is not wired
up by default** — there's no client-side collection script in this repo, and you
must add one deliberately.

Collecting device/location data may be regulated (GDPR and similar). If you
enable it: only target confirmed-malicious traffic, document a lawful basis,
and disclose it in your privacy policy. Use responsibly.

---

## 🛡️ Intended use

This is a **defensive** tool for protecting your own application. Don't use it,
or the honeypot, to target or de-anonymize people outside the context of
defending your own service.

## 📄 License

MIT — see [LICENSE](./LICENSE).
