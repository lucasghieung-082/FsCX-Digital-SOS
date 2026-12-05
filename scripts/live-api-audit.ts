// Live API connectivity audit script for DIGITAL SOS
// Tests each provider once with safe test input.
// Does NOT print or expose any API keys.

import 'dotenv/config';

import { VirusTotalProvider } from '../server/services/threat-intelligence/virusTotalProvider';
import { UrlhausProvider } from '../server/services/threat-intelligence/urlhausProvider';
import { OtxProvider } from '../server/services/threat-intelligence/otxProvider';
import { ThreatFoxProvider } from '../server/services/threat-intelligence/threatFoxProvider';
import { AbuseIpDbProvider } from '../server/services/threat-intelligence/abuseIpDbProvider';
import { OpenPhishProvider } from '../server/services/threat-intelligence/openPhishProvider';
import { UrlscanProvider } from '../server/services/threat-intelligence/urlscanProvider';
import { GoogleGenAI } from '@google/genai';
import { getEnv } from '../server/services/threat-intelligence/config';

const TEST_URL = 'https://example.com/';
const TEST_IP = '8.8.8.8';

async function testProvider(name: string, isConfigured: boolean, fn: () => Promise<{ status: string; message: string }>) {
  if (!isConfigured) {
    console.log(`${name}: NOT_CONFIGURED`);
    return;
  }
  try {
    const result = await fn();
    console.log(`${name}: CONNECTED (status=${result.status})`);
  } catch (err: any) {
    const msg = err?.message || String(err);
    if (msg.includes('401') || msg.includes('403') || msg.includes('auth') || msg.includes('API key')) {
      console.log(`${name}: AUTHENTICATION_FAILED`);
    } else if (msg.includes('429') || msg.includes('rate limit')) {
      console.log(`${name}: RATE_LIMITED`);
    } else if (msg.includes('timeout') || msg.includes('Abort')) {
      console.log(`${name}: TIMEOUT`);
    } else if (msg.includes('network') || msg.includes('fetch') || msg.includes('ECONN')) {
      console.log(`${name}: NETWORK_ERROR`);
    } else {
      console.log(`${name}: API_ERROR (${msg.slice(0, 100)})`);
    }
  }
}

async function main() {
  console.log('=== DIGITAL SOS Live API Connectivity Audit ===\n');

  // VirusTotal
  const vt = new VirusTotalProvider();
  await testProvider('VirusTotal', vt.isConfigured(), () => vt.lookupUrl(TEST_URL));

  // URLhaus
  const uh = new UrlhausProvider();
  await testProvider('URLhaus', uh.isConfigured(), () => uh.lookupUrl(TEST_URL));

  // AlienVault OTX
  const otx = new OtxProvider();
  await testProvider('AlienVault OTX', otx.isConfigured(), () => otx.lookupUrl(TEST_URL));

  // ThreatFox
  const tf = new ThreatFoxProvider();
  await testProvider('ThreatFox', tf.isConfigured(), () => tf.lookupUrl(TEST_URL));

  // AbuseIPDB (IP only)
  const ab = new AbuseIpDbProvider();
  await testProvider('AbuseIPDB', ab.isConfigured(), () => ab.lookupIp(TEST_IP));

  // OpenPhish (feed-based, no API key)
  const op = new OpenPhishProvider();
  if (op.isConfigured()) {
    try {
      const result = await op.lookupUrl(TEST_URL);
      console.log(`OpenPhish: CONNECTED (status=${result.status})`);
    } catch (err: any) {
      const msg = err?.message || String(err);
      console.log(`OpenPhish: API_ERROR (${msg.slice(0, 100)})`);
    }
  } else {
    console.log(`OpenPhish: NOT_CONFIGURED (OPENPHISH_ENABLED not set to 'true')`);
  }

  // urlscan.io (optional)
  const us = new UrlscanProvider();
  await testProvider('urlscan.io (optional)', us.isConfigured(), () => us.lookupUrl(TEST_URL));

  // Gemini AI
  const geminiKey = getEnv('GEMINI_API_KEY');
  if (geminiKey) {
    try {
      const ai = new GoogleGenAI({ apiKey: geminiKey });
      await ai.models.generateContent({
        model: 'gemini-3.1-flash-lite',
        contents: 'Say hello',
      });
      console.log('Gemini AI: CONNECTED');
    } catch (err: any) {
      const msg = err?.message || String(err);
      if (msg.includes('401') || msg.includes('403') || msg.includes('API_KEY_INVALID')) {
        console.log('Gemini AI: AUTHENTICATION_FAILED');
      } else if (msg.includes('429') || msg.includes('rate limit')) {
        console.log('Gemini AI: RATE_LIMITED');
      } else if (msg.includes('timeout')) {
        console.log('Gemini AI: TIMEOUT');
      } else {
        console.log(`Gemini AI: API_ERROR (${msg.slice(0, 100)})`);
      }
    }
  } else {
    console.log('Gemini AI: NOT_CONFIGURED');
  }

  console.log('\n=== Audit Complete ===');
}

main().catch((e) => {
  console.error('Fatal:', e.message);
  process.exit(1);
});
