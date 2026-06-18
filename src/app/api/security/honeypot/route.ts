// app/api/security/honeypot/route.ts
//
// OPTIONAL component. A "honeypot" endpoint that a blocked attacker can be
// redirected to. A client-side script (not included here — see README) collects
// browser/device fingerprint + optional geolocation and POSTs it here, which then
// enriches the data with ISP/geo lookup and forwards a detailed Discord report.
//
// ⚠️ ETHICS & LEGAL: collecting device fingerprints / geolocation can be subject
// to GDPR and similar laws. Only enable this against confirmed malicious traffic,
// document your lawful basis, and disclose it in your privacy policy. Shipped
// disabled-by-default in spirit: there is no client script in this repo.

import { NextRequest, NextResponse } from 'next/server';

export async function POST(req: NextRequest) {
  try {
    const data = await req.json();
    await sendDiscordAlert(data);
    return NextResponse.json({ success: true });
  } catch (error) {
    console.error('❌ Honeypot API error:', error);
    return NextResponse.json({
      error: 'Failed',
      details: error instanceof Error ? error.message : 'Unknown error'
    }, { status: 500 });
  }
}

/* eslint-disable @typescript-eslint/no-explicit-any */
async function sendDiscordAlert(data: any) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL || process.env.DISCORD_SECURITY_WEBHOOK;

  if (!webhookUrl) {
    console.error('❌ No Discord webhook URL found!');
    return;
  }

  // Enrich with ISP/geo info from the IP (free service, no key required).
  let ispInfo: any = null;
  try {
    const ipResponse = await fetch(`http://ip-api.com/json/${data.ip}?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query`);
    if (ipResponse.ok) {
      ispInfo = await ipResponse.json();
    }
  } catch (e) {
    console.error('Failed to get ISP info:', e);
  }

  // Build a Google Maps link from GPS (if granted) or IP-based location.
  let mapsLink = '';
  if (data.geolocation && data.geolocation.latitude) {
    mapsLink = `https://www.google.com/maps?q=${data.geolocation.latitude},${data.geolocation.longitude}`;
  } else if (ispInfo && ispInfo.lat && ispInfo.lon) {
    mapsLink = `https://www.google.com/maps?q=${ispInfo.lat},${ispInfo.lon}`;
  }

  const embed = {
    title: '🍯 HONEYPOT — Data Collected',
    description: `A blocked attacker has been exposed to the honeypot.`,
    color: 0xff0000,
    fields: [
      {
        name: '🌐 IP & ISP Information',
        value: `**IP:** \`${data.ip}\`\n${ispInfo ? `**ISP:** ${ispInfo.isp || 'Unknown'}\n**Org:** ${ispInfo.org || 'Unknown'}\n**AS:** ${ispInfo.as || 'Unknown'}\n**Country:** ${ispInfo.country || 'Unknown'} (${ispInfo.countryCode || '?'})\n**City:** ${ispInfo.city || 'Unknown'}, ${ispInfo.regionName || ''}\n**Timezone:** ${ispInfo.timezone || 'Unknown'}` : 'ISP info unavailable'}`,
        inline: false,
      },
      {
        name: '📍 Geolocation',
        value: data.geolocation && data.geolocation.latitude
          ? `**GPS:** ${data.geolocation.latitude.toFixed(6)}, ${data.geolocation.longitude.toFixed(6)}\n**Accuracy:** ${data.geolocation.accuracy}m\n[View on map](${mapsLink})`
          : ispInfo && ispInfo.lat
          ? `**Approx (from IP):** ${ispInfo.lat}, ${ispInfo.lon}\n[View on map](${mapsLink})`
          : 'Unavailable (geolocation denied)',
        inline: false,
      },
      {
        name: '🖥️ Device & Browser',
        value: `**User-Agent:** \`${data.basic?.userAgent?.substring(0, 100) || 'N/A'}...\`\n**Platform:** ${data.basic?.platform || 'N/A'}\n**Vendor:** ${data.basic?.vendor || 'N/A'}\n**Language:** ${data.basic?.language || 'N/A'}`,
        inline: false,
      },
      {
        name: '⚙️ Reason',
        value: `\`${data.reason || 'N/A'}\``,
        inline: false,
      },
    ],
    footer: { text: `Next.js Auto-SOC • ${new Date().toLocaleString('sv-SE')}` },
    timestamp: new Date().toISOString(),
  };

  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ embeds: [embed] }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('❌ Discord webhook failed:', response.status, errorText);
      throw new Error(`Discord webhook failed: ${response.status}`);
    }
  } catch (error) {
    console.error('❌ Error sending Discord webhook:', error);
    throw error;
  }
}
