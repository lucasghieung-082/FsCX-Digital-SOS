# PHASE 3.4 — THREAT DETECTION ACCURACY & FALSE POSITIVE/NEGATIVE EVALUATION REPORT

**Date:** 2026-12-02
**Role:** Senior Threat Intelligence Engineer / Security Researcher / QA Architect
**Scope:** Measure and improve the actual detection accuracy of DIGITAL SOS using a controlled, labeled synthetic benchmark. Evaluation + controlled remediation only.

---

## A. Executive Summary

This phase built a **labeled synthetic benchmark** (33 URL cases + 6 aggregation scenarios) using only RFC 2606 reserved domains and clearly fake brand-impersonation patterns — no real malicious infrastructure was accessed. The benchmark measures the deterministic URL-structure detector (`analyzeUrlStructure`) and the multi-provider aggregation engine (`aggregateThreatIntelligence`) against ground-truth labels.

**Baseline benchmark result (after remediation):**
- **TP=22, TN=10, FP=1, FN=0**
- **Precision=0.957, Recall=1.000, F1=0.978, Accuracy=0.970**

The benchmark exposed **one confirmed defect** (a crash on malformed URLs like `https://`), which was fixed. The single remaining false positive is a legitimate internationalized domain (`münchen.example.com`) flagged by the conservative punycode rule — a documented trade-off, not a threshold change.

> **Important:** These are **synthetic benchmark** results. They measure detection logic on controlled inputs and do **not** represent real-world detection performance, which depends on live provider coverage, fresh threat feeds, and real attacker behavior.

---

## B. Dataset Methodology

### Design
- **Synthetic only:** All domains use RFC 2606 reserved TLDs (`.example`, `.test`, `.invalid`, `example.com/net/org`) or clearly fake brand-impersonation strings. No real malicious sites, no credential-collection infrastructure, no third-party access.
- **Ground truth labels:** Each case is labeled `benign`, `suspicious`, or `malicious` by construction (the URL's intended risk category).
- **Prediction rule:** The detector's prediction is **positive** if `analyzeUrlStructure` emits ≥1 threat signal, **negative** otherwise.
- **Positive class for metrics:** `malicious` + `suspicious` are both "expected positive" (a suspicious structure should be flagged). `benign` is "expected negative."
- **Aggregation scenarios:** Separate set with mocked provider responses (no network) to test `aggregateThreatIntelligence` status mapping and confidence.

### Dataset size & distribution (33 URL cases)
| Category | Count | Ground truth |
|----------|-------|--------------|
| Benign (plain) | 4 | benign |
| Benign (official brand domains) | 4 | benign |
| Benign (encoded path) | 1 | benign |
| Benign (legit IDN münchen) | 1 | benign |
| Benign (multi-part TLD) | 1 | benign |
| Suspicious (http, IP, shortener, TLD, subdomain, @, punycode) | 7 | suspicious |
| Malformed | 3 | suspicious |
| Brand impersonation | 5 | malicious |
| Known phishing patterns | 3 | malicious |
| Encoded private IP | 1 | malicious |
| Homograph (Cyrillic, Greek) | 2 | malicious |
| Multi-part TLD spoof | 1 | malicious |

Plus **6 aggregation scenarios** (mocked provider responses).

---

## C. Benchmark Results (actual, from test output)

### URL structure detection (33 cases)
```
TP=22  TN=10  FP=1  FN=0
Precision = 22/(22+1) = 0.957
Recall    = 22/(22+0) = 1.000
F1        = 0.978
Accuracy  = 32/33     = 0.970
```

### Per-case detail (from test log)
- All 8 benign plain/official cases → **negative** (correct TN).
- All 7 suspicious-structure cases → **positive** (correct TP).
- All 3 malformed cases (`not-a-url`, `https://`, empty) → **positive** with `url_malformed` (correct TP; `https://` no longer crashes after fix).
- All 5 brand-impersonation cases → **positive** with `url_brand_spoofing` (correct TP).
- All 3 known-pattern cases → **positive** (correct TP).
- Encoded private IP → **positive** with `url_ip_host` (correct TP).
- Encoded benign path → **negative** (correct TN).
- Cyrillic + Greek homographs → **positive** with `url_homograph_mixed_script` (correct TP).
- `münchen.example.com` (legit IDN) → **positive** with `url_punycode` (**the 1 FP**).
- Multi-part TLD spoof (`vietcombank-secure.co.uk`) → **positive** (correct TP).
- Multi-part TLD benign (`shop.example.co.uk`) → **negative** (correct TN).

### Aggregation scenarios (6, mocked)
| Scenario | Result | Expected | Confidence |
|----------|--------|----------|------------|
| all unavailable | insufficient_data | insufficient_data ✅ | 0 |
| unavailable + no_match | insufficient_data | insufficient_data ✅ | 20 |
| single match (direct evidence) | match | match ✅ | 98 |
| suspicious only | insufficient_data | insufficient_data ✅ | 33 |
| all no_match, no unavailable | no_match | no_match ✅ | 60 |
| duplicate sourceGroup (2 matches, 1 group) | match | match ✅ | 98 (independentSourceCount=1) |

---

## D. Confidence Score Evaluation

**Formula (unifiedThreatIntelligence.ts:169):**
`confidence = min(100, round(60 + directIndependentSources*15 + maxReliability*25))` for match.

**Audit findings:**
- **Duplicate/correlated sources do NOT inflate confidence:** `sourceKey = sourceGroup || provider`. Two matches sharing `sourceGroup:'google'` yield `independentSourceCount=1` and the same confidence as a single source (verified: agg-06 conf=98 == agg-03 conf=98). ✅ Correct.
- **Unavailable providers do not inflate confidence:** all-unavailable → conf=0. ✅
- **Weak signals do not produce excessive confidence:** suspicious-only → conf=33 (capped at 60). ✅
- **Potential overconfidence (documented, not changed):** a *single* match yields conf≈98. This is arguably high for one source. Per the rule "do not arbitrarily change risk thresholds" and "do not invent statistical calibration claims without a suitable labeled dataset," the formula was **not** modified. A proper calibration would require a large labeled corpus of real provider verdicts.
- **Conflicting evidence:** `match` (direct evidence) transparently wins over `no_match`; the result reflects available evidence. ✅

---

## E. False-Positive Analysis

**The 1 FP: `https://münchen.example.com/` → `url_punycode` (severity high, 25 pts).**
- **Root cause:** The WHATWG URL parser punycodes `münchen` → `xn--mnchen-3ya...`; the rule `hostname.includes('xn--')` flags *all* punycode domains as potential homographs.
- **Why not "fixed":** Distinguishing a legitimate IDN from a homograph attack requires either (a) a curated allowlist of legitimate IDN domains (new data/dependency) or (b) lowering the rule's severity/threshold (prohibited: "do not arbitrarily change risk thresholds"). The current behavior is a **deliberate conservative trade-off**: better to flag a legitimate IDN for review than to miss a homograph attack.
- **Mitigation in place:** The homograph-specific signal (`url_homograph_mixed_script`) correctly does **not** fire on `münchen` (verified). Only the broader punycode signal fires. Users are advised to verify, not to treat the flag as confirmed malicious.

---

## F. False-Negative Analysis

**FN=0 on the synthetic set.** All malicious/suspicious structures produced ≥1 signal. This is expected because the benchmark's malicious cases are constructed to match the detector's known rules (brand keywords, known patterns, suspicious TLDs, IP hosts, homographs, encoded IPs).

**Caveat:** A synthetic set built from the detector's own rule categories cannot reveal unknown-unknowns. Real-world false negatives (novel phishing patterns, newly registered domains not yet in feeds) are **not** measured here and require live provider integration + real threat corpora.

---

## G. Changes Made

| File | Change | Reason |
|------|--------|--------|
| `server/services/threat-intelligence/urlNormalizer.ts` | Fixed fallback path: replaced `new URL(candidate).protocol` (which threw `ERR_INVALID_URL` on malformed inputs like `https://`) with a safe regex protocol extraction | **Confirmed defect (crash / DoS):** malformed URLs with explicit protocol crashed `normalizeUrl` → 500 error. Now returns safe fallback. |
| `src/data/benchmarkDataset.ts` | **Created** — 33 labeled URL cases + 6 aggregation scenarios (synthetic, RFC 2606 domains) | Benchmark dataset |
| `src/utils/detectionBenchmark.test.ts` | **Created** — benchmark runner computing TP/TN/FP/FN/precision/recall/F1 + aggregation + confidence-dedup tests | Benchmark + regression |
| `src/utils/urlNormalizer.test.ts` | Added 4 regression tests for malformed-URL crash fix | Regression coverage |

**No providers, API contracts, thresholds, or UI were changed.**

---

## H. Regression Test Results

| Category | Count |
|----------|-------|
| Previous test count (pre-3.4) | 200 |
| New benchmark tests | 9 |
| New malformed-URL regression tests | 4 |
| **Total tests** | **213** |
| **Passed** | **213** |
| **Failed** | **0** |
| TypeScript (`tsc --noEmit`) | **0 errors** (exit 0) |
| Build (`vite build`) | **Succeeds** (exit 0, built in 1.32s) |

---

## I. Remaining Limitations

1. **Synthetic benchmark only:** Results measure logic on controlled inputs, not real-world accuracy. No live provider APIs were called (no credentials).
2. **1 false positive (legit IDN punycode):** Conservative trade-off; not a threshold change.
3. **Confidence overconfidence:** Single match → ~98 confidence; not calibrated against a real labeled corpus.
4. **Homograph coverage:** Latin/Cyrillic/Greek only.
5. **Public Suffix List:** Curated ~90 entries, not full IANA PSL.
6. **Provider coverage untested live:** Real detection depends on provider API coverage/quotas.
7. **No real malicious URLs used** (by design / policy).

---

## J. Final Assessment

**Synthetic benchmark performance:** Strong — Recall 1.000, Precision 0.957, F1 0.978 on the labeled set, with 0 false negatives and 1 documented false positive. The one confirmed defect (malformed-URL crash) is fixed and regression-tested.

**Real-world performance:** **Not measured.** Cannot be inferred from synthetic tests. Requires live provider integration and real threat corpora.

**Production readiness:** This phase does **not** by itself justify production readiness. It confirms the deterministic detection logic is sound on controlled inputs and free of crashes. Production readiness still depends on the conditions in the Phase 3.3 report (credentials, `ALLOWED_ORIGINS`, live integration testing).

---

## K. Recommended Next Phase

1. **Live integration benchmark:** With real API credentials, run a larger labeled corpus (e.g., public phishing datasets like PhishTank/OpenPhish archives in a controlled lab) to measure real precision/recall.
2. **Confidence calibration:** Collect real provider verdicts to fit/calibrate the confidence formula (e.g., isotonic regression) — only with a suitable labeled dataset.
3. **IDN allowlist:** Add a curated allowlist of legitimate IDN domains to reduce the punycode false positive without weakening homograph detection.
4. **Expand homograph scripts** (Armenian, Cherokee, etc.) if threat data warrants.
5. **Full Public Suffix List** integration if the dependency constraint is lifted.

---

## Final Summary

1. **Files inspected:** `src/data/threatIntel.ts`, `src/utils/riskEngine.ts`, `server/services/threat-intelligence/urlNormalizer.ts`, `unifiedThreatIntelligence.ts`, `ssrfProtection.ts`, all 15 providers, `server.ts` routes, existing tests.
2. **Dataset created:** 33 labeled synthetic URL cases + 6 mocked aggregation scenarios (`src/data/benchmarkDataset.ts`).
3. **Benchmark results:** TP=22, TN=10, FP=1, FN=0; Precision=0.957, Recall=1.000, F1=0.978, Accuracy=0.970 (synthetic).
4. **Bugs identified:** (a) `normalizeUrl` crash on malformed `https://` (fixed); (b) legit-IDN punycode false positive (documented trade-off).
5. **Fixes implemented:** Safe protocol extraction in `urlNormalizer.ts` fallback path.
6. **Tests passed/failed:** 213/213 pass, 0 fail; tsc 0 errors; build succeeds.
7. **Remaining risks:** Synthetic-only metrics; 1 IDN FP; uncalibrated confidence; partial homograph/PSL coverage; live provider coverage untested.
8. **Recommended next phase:** Live integration benchmark with real credentials + confidence calibration on a real labeled corpus.