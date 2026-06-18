// lib/alerts.ts
//
// Shared types + helpers for security events:
//  - logSecurityEvent(): persist an event to MongoDB (history / audit trail)
//  - sendDiscordAlert():  send a rich Discord embed for an event
//
// The middleware uses the lightweight /api/security/alert route for speed (Edge
// runtime can't use Mongoose), but you can use these helpers from any Node route
// where you want both persistence and a richer alert.

export interface SecurityEvent {
  type: 'rate_limit' | 'attack' | 'suspicious' | 'blocked' | 'scan' | 'anomaly';
  severity: 'low' | 'medium' | 'high' | 'critical';
  ip: string;
  endpoint?: string;
  email?: string;
  details: string;
  requestCount?: number;
  uniqueEmails?: string[];
  paths?: string[];
  statusCodes?: number[];
  timestamp?: Date;
  userAgent?: string;
  referer?: string;
}

import mongoose from 'mongoose';

const SecurityEventSchema = new mongoose.Schema({
  type: String,
  severity: String,
  ip: String,
  endpoint: String,
  email: String,
  details: String,
  requestCount: Number,
  uniqueEmails: [String],
  paths: [String],
  statusCodes: [Number],
  userAgent: String,
  referer: String,
  timestamp: { type: Date, default: Date.now },
  resolved: { type: Boolean, default: false },
  notes: String,
});

export const SecurityEventModel = mongoose.models.SecurityEvent ||
  mongoose.model('SecurityEvent', SecurityEventSchema);

export async function logSecurityEvent(event: SecurityEvent) {
  try {
    await SecurityEventModel.create({
      ...event,
      timestamp: event.timestamp || new Date()
    });
  } catch (error) {
    console.error('Failed to log security event:', error);
  }
}

/* eslint-disable @typescript-eslint/no-explicit-any */
export async function sendDiscordAlert(event: SecurityEvent) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL;
  if (!webhookUrl) return;

  const severityConfig = {
    low: { emoji: '🟡', color: 0xFFFF00 },
    medium: { emoji: '🟠', color: 0xFFA500 },
    high: { emoji: '🔴', color: 0xFF0000 },
    critical: { emoji: '🚨', color: 0x8B0000 },
  };

  const config = severityConfig[event.severity];
  const timestamp = event.timestamp || new Date();

  const embed: any = {
    title: `${config.emoji} Security Alert: ${event.type.toUpperCase()}`,
    description: event.details,
    color: config.color,
    fields: [],
    footer: { text: 'Next.js Auto-SOC' },
    timestamp: timestamp.toISOString()
  };

  if (event.ip) {
    embed.fields.push({ name: '🌐 IP Address', value: `\`${event.ip}\``, inline: true });
  }

  if (event.endpoint) {
    embed.fields.push({ name: '📍 Endpoint', value: `\`${event.endpoint}\``, inline: true });
  }

  embed.fields.push({ name: '⚠️ Severity', value: event.severity.toUpperCase(), inline: true });
  embed.fields.push({
    name: '🕐 Time (CET)',
    value: timestamp.toLocaleString('sv-SE', { timeZone: 'Europe/Stockholm' }),
    inline: true
  });

  if (event.requestCount) {
    embed.fields.push({ name: '📊 Requests', value: `${event.requestCount}`, inline: true });
  }

  if (event.paths && event.paths.length > 0) {
    embed.fields.push({
      name: '🎯 Paths Accessed',
      value: `\`\`\`${event.paths.slice(0, 10).join('\n')}${event.paths.length > 10 ? `\n+${event.paths.length - 10} more` : ''}\`\`\``,
      inline: false
    });
  }

  if (event.uniqueEmails && event.uniqueEmails.length > 0) {
    embed.fields.push({
      name: '📧 Emails Tested',
      value: `\`\`\`${event.uniqueEmails.slice(0, 5).join('\n')}${event.uniqueEmails.length > 5 ? `\n+${event.uniqueEmails.length - 5} more` : ''}\`\`\``,
      inline: false
    });
  }

  if (event.userAgent) {
    embed.fields.push({
      name: '🖥️ User-Agent',
      value: `\`${event.userAgent.substring(0, 100)}\``,
      inline: false
    });
  }

  try {
    await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'Security Bot',
        embeds: [embed]
      })
    });
  } catch (error) {
    console.error('Failed to send Discord alert:', error);
  }
}
