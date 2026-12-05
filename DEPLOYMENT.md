# Deployment Guide

## Environment Variables
Required: DATABASE_URL, COMMUNITY_MODERATION_TOKEN
Optional: GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, URLHAUS_AUTH_KEY, OTX_API_KEY, GEMINI_API_KEY

## Vercel
Frontend built by Vite; API via api/index.ts. Migrations and imports are manual commands.

## PostgreSQL
Run `npm run migrate` manually. Import legacy with `npm run import:legacy -- --confirm`.

## Limitations
No live API keys or database configured. File storage is not production-safe.