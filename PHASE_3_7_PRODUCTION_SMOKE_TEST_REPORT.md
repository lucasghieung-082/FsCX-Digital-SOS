# PHASE 3.7 — PRODUCTION SMOKE TEST REPORT

**Date:** 2026-12-02
**Role:** Deployment & Smoke-Test Engineer
**Scope:** Deploy DIGITAL SOS to Vercel and verify via real production smoke tests.

> **Status: DEPLOYMENT NOT PERFORMED.** This report documents the completed pre-deployment audit, the required configuration, and the exact remaining steps. No deployment or production smoke test was executed. Per the rules, deployment requires user approval and a Vercel CLI/account, neither of which is available in this environment.

---

## 1. Deployment URL

**None.** No deployment was performed. No URL exists yet.

## 2. Actual Deployment Status

**NOT DEPLOYED.** Reasons:
- Vercel CLI is **not installed** in this environment (`vercel` command not found).
- Deployment requires the user's Vercel account/authorization, which must be explicitly approved.
- Per the rules: "Do not deploy automatically without presenting the required configuration and deployment steps for user approval."

## 3. Pre-Deployment Audit (completed)

| Check | Result | Evidence |
|-------|--------|----------|
| `.gitignore` excludes secrets | ✅ | `.env*` and `.env` ignored; only `.env.example` tracked |
| No secrets in frontend bundle | ✅ | Scanned `dist/` — only provider-name identifiers (`virustotal-v3`, `alienvault-otx`) found as display labels; **no API key values** |
| Serverless entrypoint | ✅ | `api/index.ts` imports `app` from `server.ts`, exports as handler |
| Vercel config | ✅ | `vercel.json`: build `npm run build`, output `dist`, rewrites `/api/(.*)`→`/api`, `maxDuration: 30` |
| `app.listen()` on Vercel | ✅ Fixed | `isDirectRun = !process.env.VERCEL` (Phase 3.5) — no listen on serverless |
| Production build (local) | ✅ | `vite build` succeeds (859ms) |
| TypeScript | ✅ | `tsc --noEmit` 0 errors |
| Full test suite | ✅ | 218/218 pass, 0 fail |
| Health endpoint | ✅ | `GET /api/health` returns status:ok, 15 providers (local smoke) |
| CORS | ✅ | Disallowed origin → no allow-origin header (local smoke) |

## 4. Environment Configuration Status (names/status only — no values)

**Required in Vercel (set in Project → Settings → Environment Variables):**

| Variable | Required? | Current Local Status | Notes |
|----------|-----------|----------------------|-------|
| `ALLOWED_ORIGINS` | **Required** | ❌ Not set | Comma-separated production origin(s), e.g. `https://your-app.vercel.app`. Without it, CORS blocks all cross-origin requests. |
| `GEMINI_API_KEY` | Optional | ✅ Set | Powers AI analysis/chat; app degrades gracefully without it |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | ✅ Set (live-verified) | |
| `VIRUSTOTAL_API_KEY` | Optional | ✅ Set (live-verified) | |
| `OTX_API_KEY` | Optional | ✅ Set (live-verified IP) | |
| `THREATFOX_API_KEY` | Optional | ✅ Set (live-verified) | |
| `ABUSEIPDB_API_KEY` | Optional | ✅ Set (live-verified) | |
| `OPENPHISH_ENABLED` | Optional | ✅ Set (`true`) | Feed-based phishing detection |
| `GOOGLE_WEB_RISK_API_KEY` | Optional | ⚠️ Set but billing/permission not enabled → `unavailable` | Enable billing or leave unset |
| `URLHAUS_AUTH_KEY` | Optional | ⚠️ Set but rejected (auth) → `unavailable` | Refresh key or leave unset |
| `URLSCAN_API_KEY` | Optional | ❌ Not set → `unavailable` | Add if Urlscan coverage desired |

**No env var values were printed or modified.**

## 5. Deployment Checklist (to be executed by user)

1. Install Vercel CLI: `npm i -g vercel` (or use the Vercel Git integration).
2. In Vercel project settings, set `ALLOWED_ORIGINS=https://<your-production-domain>`.
3. (Recommended) Re-set the optional provider keys that are live-verified; refresh or remove the rejected URLhaus key; enable Web Risk billing or remove it.
4. Deploy: `vercel --prod` (or push to the connected Git repo).
5. Wait for Vercel to confirm the deployment URL and status `READY`.
6. Run the smoke tests in Section 6 against the returned URL.
7. Do **not** weaken CORS/rate-limit/SSRF to make tests pass.

## 6. Production Smoke Tests (NOT yet executed — require a deployment)

The following must be run **after** a real deployment, against the live URL:

- [ ] `GET /api/health` → expect `status:ok`, 15 providers.
- [ ] CORS: request with allowed `Origin` → `Access-Control-Allow-Origin` present; disallowed origin → absent.
- [ ] `POST /api/analyze-link` `{"url":"https://example.com"}` → 200 + report (harmless indicator).
- [ ] `POST /api/analyze-message` with benign text → 200 + report.
- [ ] `POST /api/analyze-email` with harmless test data → 200 + analysis.
- [ ] File scanning: `POST /api/threat-intelligence/unified` `{"kind":"hash","value":"<safe-hash>"}` → 200.
- [ ] Rate limiting: exceed threshold → 429 + `Retry-After`.
- [ ] Provider unavailable: confirm `unavailable` statuses surface (not `clean`).
- [ ] Error responses: malformed input → 400 with safe message; no stack traces.

**None of these were executed** (no deployment exists).

## 7. Provider Availability (from Phase 3.5 live tests — local, not deployed)

| Status | Count | Providers |
|--------|-------|-----------|
| Live verified | 8 | Google Safe Browsing V5, VirusTotal (URL+IP), OTX (IP), ThreatFox, AbuseIPDB, PhishStats, Phishunt, OpenPhish |
| Unavailable (credentials) | 2 | Google Web Risk (billing), URLhaus (auth) |
| Not verified (no key) | 1 | Urlscan |
| Code-inspected (feed) | 4 | ThreatView URL/Domain, Phishing.Database, Feodo Tracker |

*These reflect the local `.env`; the deployed environment may differ.*

## 8. Errors and Unresolved Risks

- **Deployment not performed:** Vercel CLI absent; user approval required.
- **`ALLOWED_ORIGINS` unset:** must be configured in Vercel before CORS works.
- **3 credential issues:** URLhaus rejected, Web Risk billing, Urlscan missing.
- **No production smoke tests run:** cannot verify deployed behavior.
- OTX URL occasional timeout (retry handles); 4 feed providers not individually live-tested.

## 9. Final Production Readiness Verdict

### **NOT READY (for production) — deployment pending**

The **codebase** is production-ready (all tests/TS/build green, health endpoint working, Vercel-compatible, no secrets in bundle). However, **no deployment has occurred and no production smoke tests have been run**, so production readiness cannot be declared per the decision criteria ("Only declare PRODUCTION READY after actual deployment and successful production verification").

**What remains:**
1. User approval to deploy.
2. A Vercel account + CLI (or Git integration).
3. Set `ALLOWED_ORIGINS` (and optionally refresh credentials).
4. Deploy and confirm Vercel status `READY`.
5. Execute the Section 6 smoke tests against the live URL.
6. Upgrade verdict to **PRODUCTION READY** only if all smoke tests pass.

---

## Final Summary

1. **Deployment URL:** None (not deployed).
2. **Deployment status:** NOT DEPLOYED — Vercel CLI not installed; user approval required.
3. **Environment config:** `ALLOWED_ORIGINS` required (unset); 8 optional keys set/live-verified; 3 credential issues.
4. **Smoke tests:** NOT executed (no deployment).
5. **Provider availability:** 8 live-verified, 2 unavailable, 1 not-verified, 4 code-inspected (local).
6. **Errors/risks:** No deployment, `ALLOWED_ORIGINS` unset, credential issues, no deployed smoke tests.
7. **Verdict:** **NOT READY (deployment pending)** — code is ready; deploy + smoke-test to reach PRODUCTION READY.

**Phase 3.7 stops here pending user approval and deployment access.**