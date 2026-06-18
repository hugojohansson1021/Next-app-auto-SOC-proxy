// middleware.ts
//
// Edge middleware that acts as a lightweight, self-hosted "SOC" (Security
// Operations Center) in front of your Next.js app. It tracks per-IP request
// behaviour, auto-blocks IPs that scan or hammer sensitive endpoints, and pushes
// real-time alerts to Discord.
//
// NOTE (read the README): the in-memory tracking below is per serverless/edge
// instance. On platforms like Vercel that means counters and the runtime block
// cache do NOT reliably persist or share across instances/cold starts. For
// production-grade blocking, back the block list with a shared store (Redis /
// Upstash / MongoDB read). See README section "Limitations & production hardening".

import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

interface TrackingRecord {
  count: number;
  resetTime: number;
  firstSeen: number;
  paths: Set<string>;
  // Separate tracking for sensitive vs normal paths so legitimate browsing
  // never counts towards a block.
  sensitiveCount: number;
  sensitivePaths: Set<string>;
}

interface AttackPattern {
  totalRequests: number;
  startTime: number;
  lastAlertSent: number;
  autoBlocked: boolean;
}

// In-memory tracking (per instance — see README)
const endpointTracking = new Map<string, TrackingRecord>();
const attackPatterns = new Map<string, AttackPattern>();

// In-memory blocked IPs. Add known-bad IPs here for an immediate hard block.
// Auto-blocks are also added here at runtime (best effort — see README).
const blockedIPsCache = new Set<string>([
  // '203.0.113.10', // example: a manually blocked IP
]);

// IPs that bypass ALL security checks. Add your own office/home IP here.
const WHITELISTED_IPS = new Set<string>([
  '127.0.0.1',
  '::1',
  'localhost',
  // 'YOUR.OWN.IP.HERE',
]);

// Paths that trigger security monitoring. Everything else is logged but never
// counts towards a block, so normal page views can't get a visitor blocked.
const SENSITIVE_PATH_PATTERNS = [
  /^\/api\//,      // All API endpoints
  /^\/admin/,      // All admin pages
];

// Balanced thresholds — protect against attacks without blocking real users.
// Counts are over a rolling 60s window (see analyzeTraffic).
const AUTO_BLOCK_CONFIG = {
  CRITICAL_THRESHOLD: 25,         // 25 sensitive requests        -> auto-block
  HIGH_THRESHOLD: 18,             // 18 sensitive requests        -> warning alert
  MEDIUM_THRESHOLD: 12,           // 12 sensitive requests        -> info alert
  ENDPOINT_SCAN_THRESHOLD: 15,    // 15 different sensitive paths -> auto-block (scanning)
  SUSTAINED_ATTACK_THRESHOLD: 35, // 35 sensitive requests total  -> auto-block
};

function getClientIP(request: NextRequest): string {
  const forwarded = request.headers.get('x-forwarded-for');
  const realIP = request.headers.get('x-real-ip');

  if (forwarded) return forwarded.split(',')[0].trim();
  if (realIP) return realIP;
  return 'dev-localhost';
}

// Check if the visitor is an authenticated user (logged in via NextAuth).
// Authenticated users bypass all security checks.
function isAuthenticated(request: NextRequest): boolean {
  // NextAuth JWT cookies — both development and production variants
  const devSessionToken = request.cookies.get('next-auth.session-token');
  const prodSessionToken = request.cookies.get('__Secure-next-auth.session-token');

  if (devSessionToken || prodSessionToken) {
    return true;
  }

  return false;
}

// Check if path is sensitive (API or admin)
function isSensitivePath(path: string): boolean {
  return SENSITIVE_PATH_PATTERNS.some(pattern => pattern.test(path));
}

// Call the internal API to persist the block (MongoDB) and send a Discord alert.
async function blockIPViaAPI(
  ip: string,
  reason: string,
  severity: string,
  requestCount: number,
  paths: string[]
): Promise<void> {
  try {
    // Add to local cache immediately for instant effect on this instance.
    blockedIPsCache.add(ip);

    const baseUrl = process.env.NEXT_PUBLIC_BASE_URL || 'http://localhost:3000';

    // Fire-and-forget: persist to MongoDB and notify Discord.
    fetch(`${baseUrl}/api/security/block-ip`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ip,
        reason,
        severity,
        requestCount,
        paths,
        internalSecret: process.env.INTERNAL_API_SECRET || 'change-me'
      })
    }).catch(err => {
      console.error('Failed to call block API:', err);
    });

    console.log(`🚫 AUTO-BLOCKED: ${ip} - ${reason}`);
  } catch (error) {
    console.error('Failed to block IP:', error);
  }
}

// Send a (non-blocking) alert via the internal API.
async function sendAlertViaAPI(data: {
  type: string;
  severity: string;
  ip: string;
  endpoint: string;
  details: string;
  requestCount?: number;
  paths?: string[];
  action?: string;
}): Promise<void> {
  try {
    const baseUrl = process.env.NEXT_PUBLIC_BASE_URL || 'http://localhost:3000';

    fetch(`${baseUrl}/api/security/alert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...data,
        internalSecret: process.env.INTERNAL_API_SECRET || 'change-me'
      })
    }).catch(err => {
      console.error('Failed to send alert:', err);
    });
  } catch (error) {
    console.error('Failed to send alert:', error);
  }
}

function analyzeTraffic(ip: string, path: string, isSensitive: boolean): { record: TrackingRecord; pattern: AttackPattern } {
  const now = Date.now();
  const windowMs = 60000;

  let record = endpointTracking.get(ip);

  if (!record) {
    record = {
      count: 0,
      resetTime: now + windowMs,
      firstSeen: now,
      paths: new Set<string>(),
      sensitiveCount: 0,
      sensitivePaths: new Set<string>()
    };
    endpointTracking.set(ip, record);
  }

  // Always track total requests (for logging)
  record.count++;
  record.paths.add(path);

  // Only sensitive endpoints (API/admin) count towards blocking.
  if (isSensitive) {
    record.sensitiveCount++;
    record.sensitivePaths.add(path);
  }

  let pattern = attackPatterns.get(ip);

  if (!pattern) {
    pattern = {
      totalRequests: 0,
      startTime: now,
      lastAlertSent: 0,
      autoBlocked: false
    };
    attackPatterns.set(ip, pattern);
  }

  if (isSensitive) {
    pattern.totalRequests++;
  }

  // Lightweight visibility in logs every 5 requests.
  if (record.count % 5 === 0) {
    console.log(`📊 ${ip}: ${record.count} total requests (${record.sensitiveCount} sensitive), ${record.sensitivePaths.size} sensitive paths`);
  }

  return { record, pattern };
}

function shouldTakeAction(ip: string, record: TrackingRecord, pattern: AttackPattern): {
  shouldAlert: boolean;
  shouldBlock: boolean;
  severity?: string;
  type?: string;
  details?: string;
  reason?: string;
} {
  const now = Date.now();

  // All checks use sensitiveCount / sensitivePaths, never raw traffic.

  // CRITICAL + AUTO-BLOCK
  if (record.sensitiveCount >= AUTO_BLOCK_CONFIG.CRITICAL_THRESHOLD && !pattern.autoBlocked) {
    return {
      shouldAlert: true,
      shouldBlock: true,
      severity: 'critical',
      type: 'auto_blocked',
      details: `🚨 AUTO-BLOCKED: ${record.sensitiveCount} sensitive endpoint requests!`,
      reason: `Critical rate limit: ${record.sensitiveCount} sensitive requests`
    };
  }

  // Endpoint scanning (many distinct sensitive paths)
  if (record.sensitivePaths.size >= AUTO_BLOCK_CONFIG.ENDPOINT_SCAN_THRESHOLD && !pattern.autoBlocked) {
    return {
      shouldAlert: true,
      shouldBlock: true,
      severity: 'critical',
      type: 'auto_blocked',
      details: `🚨 AUTO-BLOCKED: Endpoint scanning (${record.sensitivePaths.size} sensitive paths)`,
      reason: `Endpoint scanning: ${record.sensitivePaths.size} sensitive paths`
    };
  }

  // Sustained attack (lots of sensitive requests over time)
  if (pattern.totalRequests >= AUTO_BLOCK_CONFIG.SUSTAINED_ATTACK_THRESHOLD && !pattern.autoBlocked) {
    return {
      shouldAlert: true,
      shouldBlock: true,
      severity: 'critical',
      type: 'auto_blocked',
      details: `🚨 AUTO-BLOCKED: Sustained attack (${pattern.totalRequests} sensitive requests)`,
      reason: `Sustained attack: ${pattern.totalRequests} sensitive requests`
    };
  }

  // HIGH (warning only) — cooldown 10 min between alerts
  if (record.sensitiveCount >= AUTO_BLOCK_CONFIG.HIGH_THRESHOLD && pattern.lastAlertSent < now - 600000) {
    return {
      shouldAlert: true,
      shouldBlock: false,
      severity: 'high',
      type: 'rate_limit',
      details: `⚠️ HIGH: ${record.sensitiveCount} sensitive requests. Approaching block threshold.`
    };
  }

  // MEDIUM (info only) — cooldown 15 min between alerts
  if (record.sensitiveCount >= AUTO_BLOCK_CONFIG.MEDIUM_THRESHOLD && pattern.lastAlertSent < now - 900000) {
    return {
      shouldAlert: true,
      shouldBlock: false,
      severity: 'medium',
      type: 'suspicious',
      details: `🔍 Suspicious: ${record.sensitiveCount} sensitive requests total.`
    };
  }

  return { shouldAlert: false, shouldBlock: false };
}

export async function middleware(request: NextRequest) {
  const path = request.nextUrl.pathname;

  // Skip static files
  if (
    path.startsWith('/_next') ||
    path.startsWith('/static') ||
    path.match(/\.(ico|png|jpg|jpeg|svg|css|js|woff|woff2|ttf)$/)
  ) {
    return NextResponse.next();
  }

  const ip = getClientIP(request);

  // Whitelist
  if (WHITELISTED_IPS.has(ip)) {
    return NextResponse.next();
  }

  // Logged-in users skip ALL security checks.
  if (isAuthenticated(request)) {
    return NextResponse.next();
  }

  // Hard block for already-flagged IPs.
  if (blockedIPsCache.has(ip)) {
    console.log(`🚫 BLOCKED IP: ${ip} → ${path} (403 Forbidden)`);
    return new NextResponse('Access Denied', { status: 403 });
  }

  const isSensitive = isSensitivePath(path);

  if (isSensitive) {
    console.log(`🔐 SENSITIVE: ${ip} → ${path}`);
  }

  // Analyze traffic (only sensitive endpoints count towards blocking)
  const { record, pattern } = analyzeTraffic(ip, path, isSensitive);
  const action = shouldTakeAction(ip, record, pattern);

  if (action.shouldAlert && action.type && action.severity && action.details) {
    // Block if needed
    if (action.shouldBlock && action.reason) {
      pattern.autoBlocked = true;

      blockIPViaAPI(
        ip,
        action.reason,
        action.severity,
        record.sensitiveCount,
        Array.from(record.sensitivePaths)
      );

      pattern.lastAlertSent = Date.now();

      console.log(`🚫 AUTO-BLOCKING: ${ip} → 403 Forbidden`);
      return new NextResponse('Access Denied - Auto-blocked', { status: 403 });
    }

    // Just alert
    sendAlertViaAPI({
      type: action.type,
      severity: action.severity,
      ip,
      endpoint: path,
      details: action.details,
      requestCount: record.sensitiveCount,
      paths: Array.from(record.sensitivePaths),
      action: '👀 Monitoring'
    });

    pattern.lastAlertSent = Date.now();
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|icon.png).*)']
}
