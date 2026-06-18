# AI Integration Guide — Next.js Auto-SOC Proxy

> **Audience:** This document is written for an AI coding agent (or a developer)
> tasked with applying this SOC system to an **existing Next.js 15+ (App Router)**
> web app. Follow the steps in order. Do not skip the verification step.

If something in the target project conflicts with an assumption here (different
auth, no `src/` dir, an existing `middleware.ts`), read the relevant
"Adaptation" note rather than overwriting blindly.

---

## 0. What you are integrating (mental model)

This is **not** a standalone app. It is a drop-in security layer made of:

1. **`src/middleware.ts`** — the engine. Runs on the Edge runtime in front of
   every request. Tracks per-IP behaviour in memory, decides alert vs. block,
   and calls the internal API routes via `fetch` (Edge can't use Mongoose).
2. **Internal API routes** (`/api/security/*`) — Node runtime. Persist blocks to
   MongoDB and send Discord alerts. Protected by a shared `INTERNAL_API_SECRET`.
3. **Lib + model** — cached Mongoose connection, security-event helpers, and the
   `BlockedIP` model with a TTL index for auto-expiry.

Data flow: `request → middleware → (fetch) → /api/security/block-ip|alert → MongoDB + Discord`.

**Critical caveat to communicate to the user:** the tracking state and runtime
block cache are **in-memory and per-instance**. On serverless platforms (Vercel)
counters reset on cold start and aren't shared across instances, and the
middleware **never reads blocks back from MongoDB**. Out of the box this is
"good enough" alerting + best-effort blocking, *not* hardened enforcement. See
[§7 Production hardening](#7-production-hardening).

---

## 1. Preconditions to check before writing any code

Run/inspect these in the **target** project first:

| Check | How | If it fails |
|---|---|---|
| Next.js 15+, App Router | `package.json` → `next` version; `app/` dir exists | App Router is required. Pages Router is not supported by this layout. |
| `src/` directory used? | Does `src/app/` exist (vs. `app/` at root)? | Determines where files go — see §3. |
| `@/*` path alias → `./src/*` | `tsconfig.json` `compilerOptions.paths` | Add the alias, or rewrite the `@/` imports to relative paths. |
| Existing `middleware.ts`? | Search project root + `src/` | **Do not overwrite.** Merge — see §4 Adaptation. |
| Auth system | NextAuth? Clerk? custom? | `isAuthenticated()` assumes NextAuth cookies — see §4. |
| MongoDB available | Is there a `MONGODB_URI` / existing Mongoose usage? | Provision a cluster, or swap the store — see §7. |
| Discord webhook | Does the user have one? | Required for alerts to be visible. Create one in a Discord channel's Integrations settings. |

---

## 2. Install dependencies

Only `mongoose` is extra (Next.js is already present):

```bash
npm install mongoose
# or: pnpm add mongoose / yarn add mongoose / bun add mongoose
```

---

## 3. Copy the files (preserve structure)

Copy from this repo's `src/` into the target, mapping to the target's layout.

**If the target uses `src/` (i.e. `src/app/`):**

```
src/middleware.ts                          → src/middleware.ts
src/lib/mongodb.ts                         → src/lib/mongodb.ts
src/lib/alerts.ts                          → src/lib/alerts.ts
src/models/BlockedIP.ts                    → src/models/BlockedIP.ts
src/app/api/security/block-ip/route.ts     → src/app/api/security/block-ip/route.ts
src/app/api/security/alert/route.ts        → src/app/api/security/alert/route.ts
src/app/api/security/honeypot/route.ts     → src/app/api/security/honeypot/route.ts   (OPTIONAL — see §6)
```

**If the target does NOT use `src/` (i.e. `app/` at root):**

- `middleware.ts` goes at the **project root** (next to `app/`), not in `src/`.
- `lib/`, `models/`, `app/api/security/*` go at the root too.
- Either set the `@/*` alias to `./*`, or change the `@/lib/...` and
  `@/models/...` imports in `block-ip/route.ts` to the correct relative/aliased
  paths. `middleware.ts` itself has **no `@/` imports**, so it's unaffected.

> `middleware.ts` must live exactly where Next.js expects it (project root, or
> `src/` if you use a `src/` dir). It cannot live in a subfolder.

---

## 4. Required code adaptations (do not skip)

The repo ships with sensible defaults but **three things are project-specific**
and live as hardcoded values inside `src/middleware.ts`.

### 4a. Whitelist your own IP

`WHITELISTED_IPS` (top of `middleware.ts`) lets trusted IPs bypass every check.
Add the operator's office/home IP so they can never lock themselves out:

```ts
const WHITELISTED_IPS = new Set<string>([
  '127.0.0.1', '::1', 'localhost',
  'YOUR.OWN.IP.HERE',
]);
```

### 4b. Auth bypass — match the target's auth system

`isAuthenticated()` returns `true` for logged-in users so real customers are
never analyzed. **It currently reads NextAuth JWT cookies:**

```ts
request.cookies.get('next-auth.session-token')          // dev
request.cookies.get('__Secure-next-auth.session-token') // prod
```

- **NextAuth v4:** works as-is.
- **NextAuth v5 / Auth.js:** cookie is usually `authjs.session-token` /
  `__Secure-authjs.session-token`. Update the names.
- **Clerk / Supabase / custom:** replace the body of `isAuthenticated()` to
  check that system's session cookie/header. Do **not** call DB/SDK code that
  isn't Edge-compatible here — cookie presence checks only.
- **No auth:** leave it returning `false` (everyone is analyzed). Fine, but lean
  more on the whitelist.

### 4c. Define what counts as "sensitive"

`SENSITIVE_PATH_PATTERNS` decides which paths count toward a block. Defaults are
`/api/*` and `/admin/*`. Add the target's sensitive surface (e.g. `/login`,
`/checkout`, `/dashboard`) if you want them protected. Normal page views should
**not** be listed, or legitimate browsing could trigger blocks.

### 4d. Merging with an existing `middleware.ts`

If the target already has middleware, **do not overwrite it**. Instead:

1. Move the SOC logic (the helper functions + the body of `middleware()`) into
   the existing file.
2. Run the SOC checks **first** (they may early-return a `403`); if they fall
   through to `NextResponse.next()`, continue into the existing logic instead of
   returning.
3. Reconcile the two `config.matcher` exports into one (there can be only one).
   The SOC matcher is broad: `['/((?!_next/static|_next/image|favicon.ico|icon.png).*)']`.

---

## 5. Environment variables

Copy `.env.example` → `.env.local` in the target and fill in:

| Variable | Required | Purpose |
|---|---|---|
| `MONGODB_URI` | ✅ | MongoDB connection string (blocks + event history). |
| `NEXT_PUBLIC_BASE_URL` | ✅ | Public URL the **middleware** uses to reach its own `/api/security/*` routes. `http://localhost:3000` in dev, the real domain in prod. Must be reachable from the deployment. |
| `INTERNAL_API_SECRET` | ✅ | Shared secret guarding the internal routes. Generate with `openssl rand -hex 32`. The middleware sends it; the routes reject calls without it. **Set it — the code falls back to the literal `'change-me'`, which is insecure.** |
| `DISCORD_WEBHOOK_URL` | ✅ | Discord webhook that receives alerts. |
| `DISCORD_SECURITY_WEBHOOK` | ⬜ | Optional fallback webhook used by `block-ip` and `honeypot`. |

> If `NEXT_PUBLIC_BASE_URL` is wrong, the middleware's `fetch` to its own routes
> silently fails (alerts are fire-and-forget) and you'll get no Discord alerts
> even though blocking logic "ran".

Remember to set the same variables in the **deployment platform's** env settings
(e.g. Vercel project → Settings → Environment Variables), not just `.env.local`.

---

## 6. Optional: honeypot

`honeypot/route.ts` is **off by default** and there is **no client script in this
repo**. It accepts a POST with attacker fingerprint/geolocation, enriches it with
ISP/geo lookup (`ip-api.com`), and posts a detailed Discord report.

⚠️ **Legal/ethical:** collecting device/location data may be regulated (GDPR and
similar). Only wire this up against confirmed-malicious traffic, with a lawful
basis, and disclose it in the privacy policy. If the user hasn't explicitly
asked for it, **skip copying this file**.

---

## 7. Production hardening (mention this to the user)

The default in-memory design is the system's main limitation. For reliable
blocking under serverless/multi-instance:

1. **Shared block list.** At the top of the middleware, read active blocks from a
   shared store (Redis/Upstash, or read `BlockedIP` from MongoDB) instead of the
   in-memory `blockedIPsCache` `Set`. Currently the middleware **never reads
   blocks back**, so a block made on one instance isn't enforced on others.
2. **Shared counters.** Move `endpointTracking` / `attackPatterns` into the same
   store (atomic `INCR` with TTL is ideal) so counts survive cold starts and are
   shared across instances.
3. **Trust the IP source.** `x-forwarded-for` can be spoofed unless requests pass
   through a trusted proxy. Vercel/Cloudflare set it correctly; a raw origin must
   validate it.
4. **NAT/IPv6 awareness.** IP blocking can catch many users behind one NAT or
   miss attackers rotating IPs. Treat it as one layer, not the whole defense.

---

## 8. Tuning reference

All in `src/middleware.ts` unless noted. Counts are over a rolling **60s** window
(`windowMs` in `analyzeTraffic`), using **sensitive** requests/paths only.

| Behaviour | Where | Default |
|---|---|---|
| Info alert | `AUTO_BLOCK_CONFIG.MEDIUM_THRESHOLD` | 12 sensitive reqs (15 min cooldown) |
| Warning alert | `AUTO_BLOCK_CONFIG.HIGH_THRESHOLD` | 18 sensitive reqs (10 min cooldown) |
| Auto-block: scanning | `AUTO_BLOCK_CONFIG.ENDPOINT_SCAN_THRESHOLD` | 15 distinct sensitive paths |
| Auto-block: volume | `AUTO_BLOCK_CONFIG.CRITICAL_THRESHOLD` | 25 sensitive reqs |
| Auto-block: sustained | `AUTO_BLOCK_CONFIG.SUSTAINED_ATTACK_THRESHOLD` | 35 sensitive reqs |
| Block durations | `AUTO_BLOCK_CONFIG` in `block-ip/route.ts` | 24h / 48h (scan) / 7d (critical) |
| Window length | `windowMs` in `analyzeTraffic` | 60000 ms |
| Alert cooldowns | `600000` / `900000` in `shouldTakeAction` | 10 / 15 min |

---

## 9. Verification checklist

After integrating, confirm it actually works:

1. **App still builds/boots:** `npm run dev` (or `build`) with no middleware/import errors.
2. **DB connects:** trigger any `/api/security/*` route; check logs for a successful Mongoose connection (no `MONGODB_URI` throw).
3. **Alert path:** from a **non-whitelisted, logged-out** client, hit a sensitive path (`/api/...`) ~12+ times within 60s → expect an INFO alert in Discord.
4. **Block path:** keep going past 25 sensitive reqs (or hit 15 distinct sensitive paths) → expect a `403 Access Denied`, a `BlockedIP` document in MongoDB, and a block alert in Discord.
5. **Bypass works:** confirm a whitelisted IP and a logged-in user are *not* blocked or alerted.
6. **TTL:** confirm the `BlockedIP` collection has a TTL index on `expiresAt` (it auto-deletes expired blocks).

If alerts never arrive but logs show decisions firing: re-check
`NEXT_PUBLIC_BASE_URL` (must be reachable from the runtime) and the webhook URL.

---

## 10. Quick summary for the agent

1. Verify Next.js 15 App Router + `src/` layout + `@/*` alias (§1).
2. `npm install mongoose` (§2).
3. Copy files to matching locations; skip honeypot unless requested (§3, §6).
4. Adapt `WHITELISTED_IPS`, `isAuthenticated()`, `SENSITIVE_PATH_PATTERNS`; merge if a middleware already exists (§4).
5. Set all env vars locally **and** on the deploy platform (§5).
6. Tell the user about the in-memory limitation and how to harden (§7).
7. Run the verification checklist (§9).
