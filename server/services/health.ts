// Health-check service: reports subsystem + provider configuration status.
// NEVER reads or returns env var values — only boolean configured/unconfigured flags.
import { getEnv } from './threat-intelligence/config';

export interface ProviderHealth {
  name: string;
  configured: boolean;
  type: 'api' | 'feed';
}

export interface HealthReport {
  status: 'ok' | 'degraded';
  timestamp: string;
  environment: string;
  providers: ProviderHealth[];
  summary: {
    total: number;
    configured: number;
    unconfigured: number;
  };
}

// Static provider registry: name + env var (or feed flag) + type.
// No secret values are ever read here — only presence checks via getEnv.
const PROVIDER_REGISTRY: Array<{ name: string; envVar?: string; feedFlag?: string; type: 'api' | 'feed' }> = [
  { name: 'virustotal-v3', envVar: 'VIRUSTOTAL_API_KEY', type: 'api' },
  { name: 'urlhaus', envVar: 'URLHAUS_AUTH_KEY', type: 'api' },
  { name: 'alienvault-otx', envVar: 'OTX_API_KEY', type: 'api' },
  { name: 'threatfox-abusech', envVar: 'THREATFOX_API_KEY', type: 'api' },
  { name: 'openphish-community', feedFlag: 'OPENPHISH_ENABLED', type: 'feed' },
  { name: 'phishstats', type: 'feed' },
  { name: 'phishunt', type: 'feed' },
  { name: 'threatview-url', type: 'feed' },
  { name: 'threatview-domain', type: 'feed' },
  { name: 'urlscan-io', envVar: 'URLSCAN_API_KEY', type: 'api' },
  { name: 'phishing-database', type: 'feed' },
  { name: 'feodo-tracker', type: 'feed' },
  { name: 'abuseipdb-v2', envVar: 'ABUSEIPDB_API_KEY', type: 'api' },
];

export function buildHealthReport(): HealthReport {
  const providers: ProviderHealth[] = PROVIDER_REGISTRY.map((p) => {
    let configured: boolean;
    if (p.envVar) {
      configured = Boolean(getEnv(p.envVar));
    } else if (p.feedFlag) {
      configured = getEnv(p.feedFlag) === 'true';
    } else {
      // No-auth feed provider: always "configured" (available without credentials).
      configured = true;
    }
    return { name: p.name, configured, type: p.type };
  });

  const configuredCount = providers.filter((p) => p.configured).length;
  const total = providers.length;

  return {
    status: 'ok',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV === 'production' ? 'production' : 'development',
    providers,
    summary: {
      total,
      configured: configuredCount,
      unconfigured: total - configuredCount,
    },
  };
}