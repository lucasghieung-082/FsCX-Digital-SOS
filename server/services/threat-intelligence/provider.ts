import type { ThreatLookupResult, ThreatStatus } from '../../../src/types/safety';

export type { ThreatLookupResult, ThreatStatus };

export interface ThreatProvider {
  name: string;
  isConfigured(): boolean;
  lookupUrl(url: string): Promise<ThreatLookupResult>;
}
