# TASK_03B_API_REQUIREMENTS_AND_GAP_ANALYSIS.md

## 1. Executive Summary
Audit-only. 13 threat-intel providers + domain intelligence + email auth + AI. No source changes. Most capabilities covered except brand impersonation/typosquatting and full redirect chain analysis.

## 2. Existing Provider Inventory
abuseIpDb, feodoTracker, openPhish, otx, phishingDatabase, phishStats, phishunt, threatFox, threatViewDomain, threatViewUrl, urlhaus, urlscan, virusTotal.

## 3. Provider-by-Provider Technical Assessment
All are HTTP JSON providers with timeouts and normalized results. Most require API keys; some (urlhaus, openPhish, phishStats) may support anonymous/public feeds. Exact quotas undocumented (UNKNOWN).

## 4. Duplicate and Overlapping Integrations
Multiple phishing feeds (openPhish, phishStats, phishingDatabase, urlhaus) overlap; each adds independent coverage. ThreatFox and OTX overlap on IOCs but different sources.

## 5. Missing Security Capabilities
- Brand impersonation/typosquatting: not covered.
- Redirect chain analysis: not explicitly implemented.
- Email reputation beyond auth: limited.
- IPv6 reputation: covered by IP providers where supported.

## 6. Recommended API Architecture
Essential: VirusTotal or OTX (multi-signal), URLhaus/OpenPhish (phishing), DNS/RDAP/TLS (domain). Recommended: AbuseIPDB, urlscan. Optional: Feodo, PhishStats, Phishunt, ThreatFox, ThreatView. Not recommended: redundant feeds without independent value (none removed; keep as optional).

## 7. Essential API List
VirusTotal, URLhaus, OpenPhish, DNS/RDAP/TLS, Google GenAI (AI analysis).

## 8. Recommended API List
AbuseIPDB, OTX, urlscan.

## 9. Optional API List
FeodoTracker, PhishStats, Phishunt, ThreatFox, ThreatViewDomain, ThreatViewUrl, PhishingDatabase.

## 10. Not Recommended Integrations
None explicitly; all provide some independent value.

## 11. Complete Environment Variable Inventory
API keys: ABUSEIPDB_API_KEY, OTX_API_KEY, VIRUSTOTAL_API_KEY, URLSCAN_API_KEY, and others per provider. Operational: PORT, NODE_ENV, VERCEL, TRUSTED_PROXY_IPS, DATABASE_URL (optional). Missing keys => provider unavailable.

## 12. API Registration Checklist
Official portals not verified; mark UNKNOWN. Free tiers unknown.

## 13. Free vs Paid Availability
UNKNOWN for most; urlhaus/openPhish likely free public feeds (not verified).

## 14. Cost and Rate Limit Considerations
Rate limits undocumented (UNKNOWN). Serverless 30s timeout risk.

## 15. Tools That Do Not Require API Keys
DNS lookups, RDAP, TLS inspection, URL structure analysis, heuristics.

## 16. Recommended Implementation Priorities
1. Distinguish unavailable from safe.
2. Add brand/typosquatting detection via heuristics.
3. Add redirect chain validation.

## 17. Final CTO Recommendation
Keep current providers; improve accuracy semantics and serverless fit. No new APIs required immediately.
