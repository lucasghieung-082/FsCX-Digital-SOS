# NEWS_FIX_REPORT

## Exact root cause
On Vercel, serverless functions run in a read-only filesystem except `/tmp`. The original news implementation wrote aggregated RSS articles to `data/news-articles.json` under `process.cwd()`, which fails in production. `writeArticles` threw during `syncNews`, leaving the in-memory cache empty and `/api/news` returning an empty array. The frontend treated empty data as no articles and showed "Không thể tải tin tức." / empty state.

## Files modified
- server.ts

## API providers involved
RSS feeds: VnExpress, Thanh Nien, Tuoi Tre, Dan Tri, VietNamNet, The Hacker News, BleepingComputer, Krebs on Security.

## Environment variables required
None new. Existing app envs unchanged.

## Changes implemented
- `ARTICLES_FILE` now uses `/tmp/news-articles.json` on Vercel.
- Added in-memory `cachedArticles` with bundled-data fallback.
- `readArticles`/`writeArticles` are best-effort and never crash sync.
- `/api/news` is async and triggers sync when cache empty.
- Initial cache seeded from bundled data before sync.

## Local test results
- lint: passed
- tests: passed
- build: passed

## Production verification results
Not performed in this environment.

## Remaining limitations
- `/tmp` persistence is ephemeral per instance; cold starts re-sync from RSS.
- RSS fetch depends on external feed availability.