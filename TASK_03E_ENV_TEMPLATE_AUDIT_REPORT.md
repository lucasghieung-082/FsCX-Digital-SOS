# .ENV TEMPLATE AUDIT REPORT

## Missing from current template
HOST, DEBUG, BOOK_LANG, METADATA_SERVER_DETECTION, and provider keys for PhishStats/Phishunt/ThreatView/PhishingDatabase (if required by those providers).

## Current template variables not clearly used
OPENPHISH_ENABLED is used. All others used. NODE_* runtime vars platform-managed.

## Proposed .env.example (audit only, not applied)
# PORT - OPTIONAL - HTTP port (default 3000)
# NODE_ENV - PLATFORM-MANAGED - development/production
# VERCEL - PLATFORM-MANAGED - set by Vercel
# GEMINI_API_KEY - OPTIONAL - AI analysis
# VIRUSTOTAL_API_KEY - OPTIONAL
# URLHAUS_AUTH_KEY - OPTIONAL
# OTX_API_KEY - OPTIONAL
# THREATFOX_API_KEY - OPTIONAL
# URLSCAN_API_KEY - OPTIONAL
# ABUSEIPDB_API_KEY - OPTIONAL
# OPENPHISH_ENABLED - OPTIONAL - enable OpenPhish
# DATABASE_URL - OPTIONAL
# TRUSTED_PROXY_IPS - OPTIONAL
# TI_RATE_LIMIT_MAX - OPTIONAL
# ALLOWED_ORIGINS - OPTIONAL
# DISABLE_HMR - OPTIONAL (local)
# HOST - OPTIONAL
# DEBUG - OPTIONAL
# BOOK_LANG - OPTIONAL
# METADATA_SERVER_DETECTION - OPTIONAL

No source or env files modified.
