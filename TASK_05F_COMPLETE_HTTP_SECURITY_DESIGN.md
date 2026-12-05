# TASK_05F_COMPLETE_HTTP_SECURITY_DESIGN.md

## 1. Complete HTTP Inventory
Outbound fetch locations:
- server.ts syncNews: fetch(src.url) hardcoded RSS sources.
- server/services/threat-intelligence/*Provider.ts: one fetch each to provider endpoints.
- server/services/domain-intelligence/rdapProvider.ts: fetch(rdapUrl).

## 2. SafeFetch Security Design
Shared safeFetch would validate initial URL, resolve DNS, validate IP, fetch with redirect manual, validate each Location before next request, enforce timeout and size, preserve headers only for same origin.

## 3. Migration Plan
Migrate each provider fetch to safeFetch; preserve headers/body. Add tests.

## 4. Concrete Test Matrix
- redirect to 127.0.0.1 -> reject
- redirect to metadata -> reject
- public redirect chain -> allow
- DNS failure -> unavailable
- timeout -> unavailable
- oversized -> reject
- auth header not leaked cross-origin -> reject/mask

## 5. Deliverable
Design only; no source changes.
