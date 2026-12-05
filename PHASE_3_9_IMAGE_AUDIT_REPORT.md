# PHASE 3.9 — Complete Website Image Audit & Repair

**Date:** 2026-12-02
**Scope:** Every image reference across all React/TSX components, routes, `public/` assets, CSS, `index.html`, and data-driven image URLs.
**Verdict:** **READY (image integrity).** No confirmed 404/broken images remain. All local references resolve to real files; external images now degrade gracefully. One component (`CyberAcademy`) is not currently routed (dead code) — its image reference was still corrected.

---

## 1. Full image inventory

### Static / literal references
| # | Location | Reference | Type | Status |
|---|----------|-----------|------|--------|
| 1 | `index.html:11` | `/assets/fpt-school-logo.png` (favicon) | public asset | OK |
| 2 | `Navbar.tsx:94` | `/assets/fpt-school-logo.png` | public asset | OK |
| 3 | `Footer.tsx:16` | `/assets/fpt-school-logo.png` | public asset | OK |
| 4 | `HomePage.tsx:47` | `/src/assets/images/digital_safety_shield_1794988463207.jpg` | dev-only abs path | **Fixed → ES import** |
| 5 | `HomeDashboard.tsx:168` | `/src/assets/images/digital_safety_shield_1794988463207.jpg` | dev-only abs path | **Fixed → ES import** |
| 6 | `CyberAcademy.tsx:149` | `/src/assets/images/academy_cyber_banner_1794988463481.jpg` | dev-only abs path | **Fixed → ES import** (component not routed) |

### Data-driven / dynamic references
| # | Location | Source | Examples | Type |
|---|----------|--------|----------|------|
| 7 | `ForWhoPage.tsx:67` | `g.img` (5 entries) | `images.pexels.com/photos/...` | external (Pexels) |
| 8 | `KnowledgeArticlePage.tsx:17` | `article.image` (6 articles, `articles.ts`) | `images.pexels.com/photos/...` | external (Pexels) |
| 9 | `NewsPage.tsx:79` | `a.image` (news API, runtime) | API-provided | external (runtime) |
| 10 | `QrScanner.tsx:354` | `img` (generated QR) | `data:image/png...` | runtime data URL |
| 11 | `UserAvatar.tsx:101` | `profile.avatarCustomDataUrl` | user data URL | runtime data URL |

### CSS
- `url(...)` in `src/**/*.css`: **none found** (no CSS background images).

### ES image imports (bundled by Vite)
- `HomePage.tsx` → `digital_safety_shield_...jpg`
- `HomeDashboard.tsx` → `digital_safety_shield_...jpg`
- `CyberAcademy.tsx` → `academy_cyber_banner_...jpg`

**Total image references:** ~20 (6 static + 5 ForWho + 6 articles + 1 news + 2 runtime). **Distinct local files:** 3 (`fpt-school-logo.png`, `digital_safety_shield_...jpg`, `academy_cyber_banner_...jpg`).

---

## 2. Root causes

1. **Inconsistent / dev-only asset paths (3 refs).** `HomePage`, `HomeDashboard`, `CyberAcademy` used absolute `/src/assets/images/...` URLs. These resolve in **dev** and in **production only because of a custom Vite plugin** `copy-unbundled-src-assets` (`vite.config.ts:15`) that copies `src/assets → dist/src/assets`. They are **not** hard-404s, but they are fragile (no content hashing, no optimization, duplicate un-hashed files in `dist`, and they break if the plugin is removed). This is the "incorrectly loaded / inconsistent" class.
2. **No fallback for external images.** `ForWhoPage`, `KnowledgeArticlePage`, `NewsPage` render external images with no `onError` handling → a 404/hotlink/offline failure produces a broken-image icon and an empty container.
3. **Dead component.** `CyberAcademy` is defined but never imported/routed in `App.tsx`, so it is tree-shaken from the build (its image import produces no hashed asset). Not a user-facing break, but noted.
4. **No missing files / capitalization / unsupported-format issues found.** All referenced local files exist with matching case; formats are PNG/JPG (supported).

> DevTools Network/Console were not available in this environment; verification was done via static analysis + production build output inspection (see §4).

---

## 3. Repairs implemented

- **Converted the 3 dev-only `/src/assets/...` references to idiomatic ES module imports** so Vite content-hashes and optimizes them and they work identically in dev and production without relying on the copy plugin:
  - `HomePage.tsx`, `HomeDashboard.tsx` → `import shieldImg from '../assets/images/digital_safety_shield_1794988463207.jpg'`
  - `CyberAcademy.tsx` → `import academyBannerImg from '../assets/images/academy_cyber_banner_1794988463481.jpg'`
  - The **same image files** are used (no arbitrary replacement); design, proportions, and subjects are unchanged.
- **Added a shared graceful fallback** `src/utils/imageFallback.ts` (`FALLBACK_IMAGE_DATA_URL` + `applyImageFallback`) and wired `onError={applyImageFallback}` into the external-image `<img>` tags in `ForWhoPage`, `KnowledgeArticlePage`, `NewsPage`. On failure it swaps to a neutral inline-SVG placeholder (no extra network request), preserving the layout box and preventing broken-image icons / empty containers. It applies once and guards against loops.
- **Did not remove** the `copy-unbundled-src-assets` plugin (its comment says "Do not remove"; it may serve other `generate_image` outputs).
- **Did not** replace existing images, alter the design, or introduce unrelated changes.

### Files modified
- `src/components/HomePage.tsx`
- `src/components/HomeDashboard.tsx`
- `src/components/CyberAcademy.tsx`
- `src/components/ForWhoPage.tsx`
- `src/components/KnowledgeArticlePage.tsx`
- `src/components/NewsPage.tsx`
- `src/utils/imageFallback.ts` *(new)*
- `src/utils/imageAudit.test.ts` *(new)*

---

## 4. Entire-website route verification

All 19 routes in `App.tsx` were audited for image usage:

| Route | Component | Image(s) | Status |
|-------|-----------|----------|--------|
| `/` | HomePage | shield (import) | OK |
| `/tools/url-checker` | LinkChecker | none | OK |
| `/tools/file-scanner` | FileScanner | none | OK |
| `/tools/password-checker` | PasswordChecker | none | OK |
| `/tools/password-generator` | PasswordGeneratorPage | none | OK |
| `/tools/ip-checker` | IpChecker | none | OK |
| `/tools/email-checker` | EmailPhishingChecker | none | OK |
| `/tools/qr-scanner` | QrScanner | generated QR (data URL) | OK |
| `/how-it-works` | HowItWorksPage | none | OK |
| `/for-whom` | ForWhoPage | 5 Pexels (external + fallback) | OK |
| `/for-who` | ForWhoPage | 5 Pexels (external + fallback) | OK |
| `/faq` | FaqPage | none | OK |
| `/about` | AboutPage | none | OK |
| `/knowledge` | KnowledgePage | none (list) | OK |
| `/knowledge/:slug` | KnowledgeArticlePage | article Pexels (external + fallback) | OK |
| `/community/reports` | CommunityReportsPage | none | OK |
| `/community/report` | CommunityReportPage | none | OK |
| `/admin/threat-intelligence` | AdminThreatIntelPage | none | OK |
| `/news` | NewsPage | API images (external + fallback) | OK |

Layout is responsive (Tailwind `sm:/md:/lg:` grids, `object-cover`, fixed `h-40/h-48/h-56/h-64` containers) and shared `Layout` (Navbar/Footer/backgrounds) is image-free except the logo (OK). Desktop and mobile use the same components with responsive classes; no route has an empty/broken image container after the fixes.

**Production build asset check:** `dist/assets/digital_safety_shield_1794988463207-By_wEqFN.jpg` (hashed) and `dist/assets/fpt-school-logo.png` are emitted; **no `/src/assets/` string remains in built JS**. (`academy_cyber_banner` is not emitted as a hashed asset because `CyberAcademy` is not in the build graph; the raw file is still copied to `dist/src/assets/` by the plugin.)

---

## 5. Automated checks

`src/utils/imageAudit.test.ts` (5 tests) walks `src/` + `index.html` and asserts:
- Image references are discovered.
- **No dev-only `/src/assets/...` references remain** (production-path regression guard).
- Every local `/assets/...` reference resolves to a real file in `public/`.
- Every imported image file exists on disk.
- External image URLs are well-formed (http/https/data only).

Run: `node_modules\.bin\tsx.cmd --test src\utils\imageAudit.test.ts`

---

## 6. Test & build results (actual)

| Check | Command | Result |
|-------|---------|--------|
| Image audit | `tsx --test src\utils\imageAudit.test.ts` | **5 pass / 0 fail** |
| Full suite | `tsx --test src\utils\*.test.ts` | **249 pass / 0 fail** |
| TypeScript | `tsc --noEmit` | **0 errors** |
| Production build | `vite build` | **exit 0** |

---

## 7. Remaining external image dependencies

- **Pexels** (`images.pexels.com`) — 5 ForWho images + 6 knowledge-article images. Hotlink-friendly with `?auto=compress&cs=tinysrgb&w=1200`; attribution/credits already present in the UI. Now protected by the fallback.
- **News API images** (`NewsPage`) — runtime-provided; has a "Không có hình ảnh" placeholder when absent and now the fallback on error.
- **Google Fonts** (`index.html`) — external stylesheet (not an image), preconnected.
- No other external image hosts.

---

## 8. Readiness

**READY (image integrity).** No confirmed broken images; all local references resolve; external images degrade gracefully; automated audit guards against regressions. Caveats: `CyberAcademy` is currently unrouted (dead code), and external Pexels/News images remain a network dependency (mitigated by fallback). No real-world visual QA in a live browser was possible in this environment; verification is via static analysis + production build inspection.