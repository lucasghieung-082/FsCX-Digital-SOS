# RISK SCORE / VERDICT CONSISTENCY REPORT

**Date:** 2026-12-02
**Bug:** UI hiển thị `Verdict = ĐÁNG NGỜ` + `Risk score = 0/100` + `Có nhiều dấu hiệu có thể liên quan đến lừa đảo.` — trạng thái không nhất quán.
**Verdict:** **FIXED (root cause ở tầng dữ liệu + logic nghiệp vụ, không phải che giao diện).**

---

## 1. Root cause (chính xác)

`score` và `conclusion` được tính từ **hai nguồn dữ liệu khác nhau** trong `buildUnifiedRiskReport` (`src/utils/riskEngine.ts`):

- **Risk score** chỉ cộng điểm từ **static signals** (`calculateVerifiableRiskScore`). Không có static signal ⇒ `score = 0`.
- **Conclusion** lại bị đẩy sang `suspicious` bởi **threat-intelligence provider**:
  - `hasSuspicious` (một provider trả `status: 'suspicious'` — bằng chứng **gián tiếp**), hoặc
  - `hasMatch` với `matchCount < 2` (một provider `match` đơn lẻ).

Vì vậy khi URL **không có static signal** (score 0) nhưng provider trả `suspicious`/`match` đơn lẻ ⇒ `conclusion = 'suspicious'` trong khi `score = 0`.

Frontend `LinkChecker.tsx` render:
- Tiêu đề verdict: `CONCLUSION_TITLE[report.conclusion]` → `ĐÁNG NGỜ`.
- Điểm: `report.score` → `0`.
- Dòng thông điệp: `CONCLUSION_CAPTION[report.conclusion]` → `"Có nhiều dấu hiệu có thể liên quan đến lừa đảo."` (keyed theo **conclusion**, không theo score).

⇒ Trạng thái `ĐÁNG NGỜ + 0/100 + "Có nhiều dấu hiệu..."` là **tất yếu** khi có provider suspicion/đơn lẻ mà không có static signal. Đây chính là "verdict và score tính từ hai nguồn khác nhau".

> Lưu ý: `RiskReportCard.tsx` còn có thể hiển thị `insufficient_data` nhưng vẫn dùng `levelMeta.desc` của `LEVEL_1` ("Chưa phát hiện...") — cũng là một dạng không nhất quán, đã xử lý luôn.

---

## 2. Files đã sửa

| File | Thay đổi |
|------|----------|
| `src/utils/riskEngine.ts` | Sửa logic `conclusion` trong `buildUnifiedRiskReport` (nguồn gốc lỗi). |
| `src/utils/riskDisplay.ts` *(mới)* | Helper `isScoreMeaningful` / `scoreDisplayText` / `scoreBarWidth`. |
| `src/components/LinkChecker.tsx` | Hiển thị điểm: `—` + thông điệp "chưa đủ dữ liệu" khi điểm không đáng tin; ẩn `/100` và bar tương ứng. |
| `src/components/RiskReportCard.tsx` | Cùng logic hiển thị điểm; header `insufficient_data` dùng action/desc trung tính thay vì mô tả LEVEL_1. |
| `src/utils/riskScoreVerdictConsistency.test.ts` *(mới)* | 9 regression tests. |

Không sửa API response shape (giữ nguyên `report.score`, `report.conclusion`, `report.riskLevel`, `threatIntel.confidenceScore`). Không hạ ngưỡng phát hiện. Không gán điểm tùy tiện.

---

## 3. Quy tắc tính điểm & verdict sau khi sửa

### 3.1 Risk score (không đổi)
```
score = clamp(0,100, Σ points các static signal (id duy nhất))
riskLevel = score>=70 ? LEVEL_4 : score>=45 ? LEVEL_3 : score>=20 ? LEVEL_2 : LEVEL_1
```
`score` **chỉ** phản ánh rủi ro cấu trúc tĩnh. Không cộng điểm cho provider.

### 3.2 Conclusion (đã sửa — nhất quán với score)
```
hasMatch      = có provider status ∈ {match, malicious}
matchCount    = số provider match (thô)
hasSuspicious = có provider status == suspicious
hasStaticSignal = signals.length > 0

conclusion =
  hasInsufficientData            ? insufficient_data
  : hasMatch && matchCount>=2    ? dangerous          // >=2 nguồn trực tiếp
  : hasMatch                     ? suspicious         // 1 nguồn trực tiếp
  : hasStaticSignal              ? suspicious         // có tín hiệu tĩnh (score>0)
  : hasSuspicious                ? insufficient_data  // CHỈ nghi ngờ gián tiếp, score 0 -> KHÔNG đủ
  : sufficientNoMatch            ? no_threat_detected
  :                                insufficient_data
```
Thay đổi cốt lõi: **provider `suspicious` đơn thuần (gián tiếp) KHÔNG còn tạo verdict `suspicious` khi không có static signal** → chuyển thành `insufficient_data`. `dangerous` vẫn cần ≥2 match. `no_threat_detected` không bao giờ xuất hiện khi còn static signal.

### 3.3 Phân biệt 3 khái niệm (không trộn lẫn)
- **Risk score (0–100):** mức độ rủi ro **cấu trúc tĩnh**. Chỉ hiển thị dạng số khi `isScoreMeaningful === true`.
- **Confidence (0–100):** độ tin cậy **bằng chứng provider** (`aggregateThreatIntelligence.confidenceScore`), hiển thị riêng ở khối "Tóm tắt hệ thống bảo mật".
- **Số suspicious signals:** số provider trả `suspicious` (`threatIntel.suspiciousCount`), không đồng nghĩa verdict.

### 3.4 Hiển thị khi dữ liệu không đủ
`isScoreMeaningful(report)` = `false` khi:
- `conclusion === 'insufficient_data'`, hoặc
- `score === 0` và `conclusion ∈ {suspicious, dangerous}` (verdict do provider trực tiếp, không có static rule).

Khi đó UI hiển thị `—` (không phải `0/100`) + thông điệp "Chưa đủ dữ liệu quy tắc để chấm điểm rủi ro (0 tín hiệu tĩnh)…". `no_threat_detected` với `0/100` vẫn là hợp lệ (đã kiểm tra đủ nguồn, không có tín hiệu).

---

## 4. Test trước / sau

### Trước khi sửa (mô phỏng)
`build(CLEAN, [otx:suspicious, gsb:no_match])` → `conclusion='suspicious'`, `score=0` ⇒ UI `ĐÁNG NGỜ + 0/100 + "Có nhiều dấu hiệu..."` (đúng lỗi báo).

### Sau khi sửa (đo bằng test)
| Tình huống | conclusion | score | isScoreMeaningful | UI score |
|------------|-----------|-------|-------------------|----------|
| Provider suspicious đơn thuần, không static | `insufficient_data` | 0 | false | `—` |
| 1 provider match, không static | `suspicious` | 0 | false | `—` |
| ≥2 provider match | `dangerous` | 0 | false | `—` |
| Static signal (brand/IP) | `suspicious` | >0 | true | số thật |
| Clean + đủ no_match | `no_threat_detected` | 0 | true | `0/100` |
| Provider unavailable | `insufficient_data` | 0 | false | `—` |

`riskScoreVerdictConsistency.test.ts` (9 tests) bao phủ: SUSPICIOUS+score0, DANGEROUS+score0, SAFE còn tín hiệu, INSUFFICIENT_DATA+score0, invariant "threat verdict + score 0 phải có direct match", và ánh xạ hiển thị frontend theo dữ liệu API.

### Kết quả thực tế
| Check | Lệnh | Trước | Sau |
|-------|------|-------|-----|
| Consistency tests | `tsx --test src\utils\riskScoreVerdictConsistency.test.ts` | (chưa có) | **9 pass / 0 fail** |
| Full suite | `tsx --test src\utils\*.test.ts` | 249 pass | **258 pass / 0 fail** |
| TypeScript | `tsc --noEmit` | 0 | **0 errors** |
| Build | `vite build` | 0 | **exit 0** |

---

## 5. Giới hạn còn lại

1. **Provider `match` đơn lẻ vẫn cho `suspicious` + score 0** (đúng: có bằng chứng trực tiếp, nhưng không có static rule). Đã hiển thị `—` + confidence để không gây hiểu nhầm; không gán điểm giả.
2. **`dangerous` với score 0** (≥2 provider match, không static) là hợp lệ về bằng chứng nhưng score hiển thị `—`. Nếu muốn có điểm số trực quan, cần một cơ chế quy đổi confidence→điểm **riêng** (không trộn vào risk score tĩnh) — chưa làm để tránh gán điểm tùy tiện.
3. **`confidenceScore` và `score` khác đơn vị** (bằng chứng provider vs rủi ro tĩnh). Người dùng cần đọc cả hai; không thể hợp nhất mà không định nghĩa lại mô hình điểm.
4. Chưa có kiểm thử trình duyệt tự động cho render thực tế (môi trường không có DevTools); logic hiển thị đã được tách thành helper thuần và test bằng dữ liệu API mô phỏng.
5. Các ngưỡng phát hiện **không bị hạ**; `INSUFFICIENT_DATA` **không** bị biến thành `SAFE`.