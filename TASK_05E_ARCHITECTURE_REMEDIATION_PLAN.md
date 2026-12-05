# TASK_05E_ARCHITECTURE_REMEDIATION_PLAN.md

## 1. Outbound HTTP Inventory
All provider fetch calls are in server/services/threat-intelligence/*Provider.ts and rdapProvider.ts. server.ts syncNews fetches hardcoded sources. No axios/undici. Redirects not explicitly handled (fetch default follows).

## 2. Shared HTTP Layer Design
Propose safeFetch wrapper in ssrfProtection that validates URL, resolves DNS, validates IP, fetches with redirect: manual, validates each Location, enforces timeout/size.

## 3. Migration Plan
Phase 1: implement safeFetch. Phase 2: migrate providers. Phase 3: tests. Phase 4: remove direct fetch.

## 4. Verdict Regression Test Plan
Tests for all unavailable, timeout, missing creds, partial availability, malicious evidence, insufficient evidence, confidence.

## 5. Serverless Test Plan
Tests importing api/index.ts with and without VERCEL; verify no listener.

## 6. Deliverable
Plan only; no source changes.
