# PHASE 4.1 — DETECTION LOGIC HARDENING REPORT

**Date:** 2026-12-02
**Scope:** Lõi phát hiện (IDN/homograph, open redirect, provider correlation, benchmark, verdict/score/confidence consistency). Không thêm tính năng, không đổi giao diện.

---

## 1. Executive summary

Đã sửa 3 lỗi gốc có bằng chứng, mỗi lỗi kèm regression test, và mở rộng benchmark từ 182 → **203** trường hợp:

| Hạng mục | Trước (Phase 4.0) | Sau (Phase 4.1) |
|----------|-------------------|-----------------|
| Legit-IDN false positive | 4 FP (münchen, bücher, 例え, naïve) | **0 FP** (8 legit-IDN → 8 TN) |
| Open-redirect false negative | 4 FN | **0 FN** (17 mocked-redirect → 16 TP + 1 TN nội bộ) |
| Provider correlation | `matchCount` thô → correlated feeds có thể tạo `dangerous` giả | `matchCount` khử trùng theo `sourceGroup` → chỉ ≥2 nguồn **độc lập** mới `dangerous` |
| Benchmark (203) | P/R/F1 97.0%, Acc 95.2%, FP=4, FN=4 | **P/R/F1/Acc 100%, FP=0, FN=0**, InsRate 8.4% |
| Tests | 258 pass | **268 pass / 0 fail** |
| TypeScript | 0 | **0 errors** |
| Build | 0 | **exit 0** |

**Final verdict: READY** (không tuyên bố độ chính xác thực tế từ dữ liệu synthetic).

---

## 2. Root cause từng lỗi

### 2.1 Legit-IDN false positive
`analyzeUrlStructure` gắn `url_punycode` (25đ, high) cho **mọi** host chứa `xn--`. Vì `new URL()` punycode-hoá IDN hợp lệ (münchen → `xn--mnchen-3ya...`), các domain quốc tế hợp lệ bị đánh dấu `suspicious` oan.

### 2.2 Open-redirect false negative
Engine chỉ phân tích **host**, không đọc tham số query `redirect/next/url/to/...`. URL dạng `example.com/?next=https://evil.test/` (host `example.com` sạch) → `no_threat_detected` (FN).

### 2.3 Provider correlation
`buildUnifiedRiskReport` tính `matchCount` = **số thô** provider `match`. Nhiều provider dùng chung nguồn (phishing-feed ×4, threatview-feed ×2) nên 4 feed cùng khớp → `matchCount=4` → `dangerous` dù chỉ **1 nguồn độc lập**. Confidence đã khử trùng (sourceKey) nhưng verdict thì chưa → mâu thuẫn.

---

## 3. Files changed

| File | Thay đổi |
|------|----------|
| `src/utils/unicode.ts` *(mới)* | Punycode decoder (RFC 3492) + `hasMixedScripts` + `decodeHostname` (browser-safe, không import Node `url`). |
| `src/utils/riskEngine.ts` | (a) `url_punycode` có điều kiện; (b) thêm `url_open_redirect`; (c) `matchCount` khử trùng theo `sourceGroup`; (d) mở rộng kiểu `providerResults`. |
| `src/data/benchmarkDataset.ts` | Sửa nhãn u-04 (punycode brand hợp lệ), rd-02/05/07/09 (redirect ngoài), ct-07/11 (correlated → suspicious); **+21** case mới. |
| `src/utils/phase41DetectionHardening.test.ts` *(mới)* | 10 regression tests. |

Không đụng `server.ts`, `ssrfProtection.ts`, rate limit, CORS, health endpoint, Vercel config, credentials.

---

## 4. Logic trước / sau

### 4.1 Punycode (Task 1)
**Trước:** `if (hostname.includes('xn--')) → url_punycode (25, high)`.
**Sau:**
```
if (hostname.includes('xn--')) {
  decoded = decodeHostname(hostname)            // xn-- → Unicode
  decodedMixed = hasMixedScripts(decoded.unicode) // Latin + Cyrillic/Greek
  decodedBrand = !official && registry.keywords.some(k => decoded.unicode.includes(k))
  if (decoded.invalidPunycode || decodedMixed || decodedBrand)
      → url_punycode (25, high, evidence "host → unicode")
  // ngược lại: IDN một hệ chữ hợp lệ → KHÔNG gắn cờ
}
```
Kết quả: münchen/bücher/例え/naïve (một hệ chữ) → không cờ; аpple/аррӏе/shоpee/gоogle/mіcrosoft/vіetcombank (trộn hệ chữ) và punycode hỏng → vẫn cờ. Không whitelist toàn bộ IDN.

### 4.2 Open redirect (Task 2)
**Trước:** không phân tích query.
**Sau:** duyệt tham số redirect (`redirect, redirect_url, next, url, to, return, continue, dest, goto, target, link, out, r, u, image_url, …`), giải mã lồng tối đa 2 lớp, lấy host đích; nếu là `http(s)://` hoặc `//` và **registrable domain khác** host hiện tại → `url_open_redirect` (20đ, medium). Redirect nội bộ (cùng root) → bỏ qua. **Không fetch** URL đích.

### 4.3 Provider correlation (Task 3)
**Trước:** `matchCount = số provider match (thô)`.
**Sau:**
```
matchSourceKeys = Set(providerResults.filter(match).map(r => r.sourceGroup || r.provider))
matchCount = matchSourceKeys.size
```
`dangerous` cần `matchCount >= 2` **nguồn độc lập**. Confidence vẫn khử trùng như cũ. Direct match đơn lẻ → `suspicious` (không mất bằng chứng). Unavailable → không bao giờ thành no_match.

---

## 5. Provider correlation audit (15 providers)

| Nhóm nguồn (sourceGroup) | Providers | Số nguồn độc lập |
|--------------------------|-----------|------------------|
| `phishing-feed` | openphish-community, phishstats, phishunt, phishing-database | 1 (4 provider) |
| `threatview-feed` | threatview-url, threatview-domain | 1 (2 provider) |
| `feodo` | feodo-tracker | 1 |
| `urlscan` | urlscan-io | 1 |
| (độc lập) | virustotal-v3, google-web-risk, google-safe-browsing-v5, urlhaus, threatfox-abusech, alienvault-otx, abuseipdb-v2 | 7 |

- **Không cộng confidence nhiều lần:** `sourceKey = sourceGroup || provider` đã dùng cho `independentSourceCount`/`directIndependentSources` (giữ nguyên).
- **Không để unavailable = no_match:** aggregation trả `insufficient_data` khi có unavailable (giữ nguyên, có test).
- **Không tạo tin cậy giả từ nguồn tương quan:** `matchCount` nay khử trùng → correlated feeds không đẩy lên `dangerous` (mới).
- **Không bỏ direct match hợp lệ:** 1 match độc lập vẫn `suspicious`; ≥2 nguồn độc lập → `dangerous`.
- **Direct vs indirect:** `match/malicious` = direct; `suspicious` = indirect → chỉ `insufficient_data` (không `suspicious`+0).

---

## 6. Benchmark trước / sau

| | Cases | TP | TN | FP | FN | INS | Precision | Recall | F1 | Accuracy | InsRate |
|---|-------|----|----|----|----|-----|-----------|--------|----|----------|---------|
| Trước (182) | 182 | 129 | 31 | 4 | 4 | 14 | 97.0% | 97.0% | 97.0% | 95.2% | 7.7% |
| Sau (203) | 203 | 143 | 43 | 0 | 0 | 17 | 100% | 100% | 100% | 100% | 8.4% |

Per-category nổi bật (sau): legit-idn 8 TN (0 FP), punycode 7 TP, mocked-redirect 16 TP + 1 TN, malformed 16 TP, conflicting-ti 10 TP + 2 TN + 4 INS, unavailable-provider 2 TP + 13 INS. **INSUFFICIENT_DATA không bị gộp vào SAFE** (AccStrict 91.6% tách riêng).

---

## 7. TP/TN/FP/FN (sau, 203 cases)

- **TP=143, TN=43, FP=0, FN=0, INSUFFICIENT=17.**
- FP/FN = 0 trên toàn bộ corpus synthetic (không hardcode; nhãn expected rõ ràng trong dataset).

---

## 8. Precision / Recall / F1 / Accuracy

- Precision 100% · Recall 100% · F1 100% · Accuracy 100% (trên tập quyết định được) · AccuracyStrict 91.6% (tính cả insufficient) · Insufficient-data rate 8.4%.
- Không tối ưu để làm đẹp: các thay đổi là sửa root cause (IDN, redirect, correlation), không chỉnh score cho case.

---

## 9. Regression test results

| Test file | Kết quả |
|-----------|---------|
| `phase41DetectionHardening.test.ts` (mới) | 10 pass / 0 fail |
| `riskScoreVerdictConsistency.test.ts` (Phase 4.0) | 9 pass (không hồi quy) |
| `phase38DetectionBenchmark.test.ts` | pass (FP=0, FN=0) |
| `detectionBenchmark.test.ts` (legacy 3.4) | pass |
| Toàn bộ `src\utils\*.test.ts` | **268 pass / 0 fail** |
| `tsc --noEmit` | **0 errors** |
| `vite build` | **exit 0** |

---

## 10. Security verification

- **SSRF:** không thêm fetch; open-redirect chỉ parse query (không truy cập đích). `ssrfProtection.ts` không đổi.
- **URL normalization:** `urlNormalizer.ts` không đổi; `unicode.ts` chỉ thêm decode thuần.
- **Rate limiting / CORS allowlist:** không đụng.
- **Provider retry:** `unifiedThreatIntelligence.ts` không đổi (retry/backoff giữ nguyên).
- **Risk score consistency (Phase 4.0):** helper `riskDisplay` + logic conclusion giữ nguyên; verdict/score/confidence nhất quán.
- **Health endpoint / Vercel:** không đụng.
- Không giảm bảo mật để tăng benchmark; không xóa provider; không đổi credentials.

---

## 11. Remaining limitations

1. **Punycode không hợp lệ “mềm”:** một số nhãn `xn--` giải mã ra chuỗi Latin đơn hệ chữ (không phải brand) sẽ không bị cờ — chấp nhận được (không phải homograph thật). IDNA strict (UTS46) chưa được tái hiện đầy đủ trong browser.
2. **Open redirect một tầng:** chỉ phân tích tham số redirect của URL gốc, không đệ quy vào đích; không phát hiện redirect qua chuỗi nhiều bước (cần fetch — ngoài phạm vi, tránh SSRF).
3. **Redirect nội bộ sang subdomain khác cùng root** không bị cờ (đúng thiết kế, tránh FP).
4. **Provider correlation** dựa trên `sourceGroup` do provider tự khai báo; nếu một feed dùng chung backend nhưng khai báo khác group thì không khử trùng được.
5. **Dữ liệu synthetic:** không tuyên bố độ chính xác thực tế; domain phishing mới chưa có trong feed vẫn `no_match`/`insufficient_data`.
6. Chưa có kiểm thử trình duyệt tự động cho render; logic đã tách helper thuần + test dữ liệu.

---

## 12. Final verdict

**READY.** 3 lỗi gốc đã sửa đúng root cause, có regression tests, benchmark mở rộng 203 case với FP=0/FN=0, 268 tests pass, tsc 0, build 0, bảo mật không đổi. Các giới hạn còn lại (mục 11) không chặn phát hành nhưng cần theo dõi.