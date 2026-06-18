// app/api/security/block-ip/route.ts
//
// Persists an auto/manual IP block to MongoDB and sends a Discord alert.
// Called by the middleware when a block decision is made. Protected by a shared
// INTERNAL_API_SECRET so it can't be triggered by outside callers.

import { NextRequest, NextResponse } from "next/server";
import connectDB from "@/lib/mongodb";
import BlockedIP from "@/models/BlockedIP";

const AUTO_BLOCK_CONFIG = {
  DEFAULT_BLOCK_DURATION: 24 * 60 * 60 * 1000,      // 24h
  CRITICAL_BLOCK_DURATION: 7 * 24 * 60 * 60 * 1000, // 7 days
  SCAN_BLOCK_DURATION: 48 * 60 * 60 * 1000,         // 48h
};

/* eslint-disable @typescript-eslint/no-explicit-any */
async function sendDiscordAlert(data: any) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL || process.env.DISCORD_SECURITY_WEBHOOK;

  if (!webhookUrl) {
    console.error('❌ No Discord webhook URL found! Check DISCORD_WEBHOOK_URL / DISCORD_SECURITY_WEBHOOK');
    return;
  }

  const severityConfig = {
    low: { emoji: '🟡', color: 0xFFFF00 },
    medium: { emoji: '🟠', color: 0xFFA500 },
    high: { emoji: '🔴', color: 0xFF0000 },
    critical: { emoji: '🚨', color: 0x8B0000 },
  };

  const config = severityConfig[data.severity as keyof typeof severityConfig];
  const timestamp = new Date();

  const fields = [
    { name: '🌐 IP', value: `\`${data.ip}\``, inline: true },
    { name: '⚠️ Severity', value: data.severity.toUpperCase(), inline: true },
    { name: '🕐 Time', value: timestamp.toLocaleString('sv-SE', { timeZone: 'Europe/Stockholm' }), inline: true },
    { name: '📊 Requests', value: `${data.requestCount}`, inline: true },
    { name: '⚡ Action', value: '🚫 **IP AUTOMATICALLY BLOCKED**', inline: true },
  ];

  if (data.paths?.length) {
    const pathsList = data.paths.slice(0, 10).join('\n');
    fields.push({
      name: '🎯 Attacked Paths',
      value: `\`\`\`${pathsList}\`\`\``,
      inline: false
    });
  }

  const embed = {
    title: `${config.emoji} SECURITY ALERT: IP AUTO-BLOCKED`,
    description: `**Reason:** ${data.reason}\n\n⚠️ This IP has been automatically blocked.`,
    color: config.color,
    fields,
    footer: { text: 'Next.js Auto-SOC' },
    timestamp: timestamp.toISOString()
  };

  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'Security Bot 🚨',
        embeds: [embed]
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('❌ Discord API error:', response.status, errorText);
    }
  } catch (error) {
    console.error('❌ Discord fetch failed:', error);
  }
}

export async function POST(request: NextRequest) {
  try {
    const { ip, reason, severity, requestCount, paths, internalSecret } = await request.json();

    // Security check — reject calls without the shared secret.
    if (internalSecret !== process.env.INTERNAL_API_SECRET) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    await connectDB();

    // Pick block duration based on severity / reason.
    let blockDuration = AUTO_BLOCK_CONFIG.DEFAULT_BLOCK_DURATION;
    if (severity === 'critical') {
      blockDuration = AUTO_BLOCK_CONFIG.CRITICAL_BLOCK_DURATION;
    } else if (reason.toLowerCase().includes('scan')) {
      blockDuration = AUTO_BLOCK_CONFIG.SCAN_BLOCK_DURATION;
    }

    const expiresAt = new Date(Date.now() + blockDuration);

    // Upsert so repeat offenders refresh their block instead of erroring.
    await BlockedIP.findOneAndUpdate(
      { ip },
      {
        $set: {
          ip,
          reason,
          blockType: 'auto',
          severity,
          blockedAt: new Date(),
          expiresAt,
          requestCount,
          paths,
          lastAttempt: new Date(),
        },
        $setOnInsert: {
          attemptsSinceBlock: 0,
          permanent: false,
        }
      },
      { upsert: true, new: true }
    );

    const hoursBlocked = Math.round(blockDuration / (60 * 60 * 1000));
    console.log(`🚫 Saved block: ${ip} for ${hoursBlocked}h`);

    await sendDiscordAlert({ ip, reason, severity, requestCount, paths });

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error('Block API error:', error);
    return NextResponse.json({ error: 'Failed' }, { status: 500 });
  }
}
