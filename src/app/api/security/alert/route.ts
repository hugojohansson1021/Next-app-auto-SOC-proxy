// app/api/security/alert/route.ts
//
// Sends a non-blocking security alert to Discord (warning / info / suspicious).
// Used by the middleware for events below the auto-block threshold.
// Protected by the shared INTERNAL_API_SECRET.

import { NextRequest, NextResponse } from "next/server";

export async function POST(request: NextRequest) {
  try {
    const data = await request.json();

    if (data.internalSecret !== process.env.INTERNAL_API_SECRET) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    const webhookUrl = process.env.DISCORD_WEBHOOK_URL;
    if (!webhookUrl) {
      return NextResponse.json({ error: 'No webhook' }, { status: 500 });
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
      { name: '📍 Endpoint', value: `\`${data.endpoint}\``, inline: true },
      { name: '⚠️ Severity', value: data.severity.toUpperCase(), inline: true },
      { name: '🕐 Time', value: timestamp.toLocaleString('sv-SE', { timeZone: 'Europe/Stockholm' }), inline: true },
    ];

    if (data.requestCount) {
      fields.push({ name: '📊 Requests', value: `${data.requestCount}`, inline: true });
    }

    if (data.action) {
      fields.push({ name: '⚡ Action', value: data.action, inline: true });
    }

    const embed = {
      title: `${config.emoji} Security Alert: ${data.type.toUpperCase()}`,
      description: data.details,
      color: config.color,
      fields,
      footer: { text: 'Next.js Auto-SOC' },
      timestamp: timestamp.toISOString()
    };

    await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'Security Bot',
        embeds: [embed]
      })
    });

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error('Alert API error:', error);
    return NextResponse.json({ error: 'Failed' }, { status: 500 });
  }
}
