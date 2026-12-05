# TASK_06E_ENVIRONMENT_LOADING_INVESTIGATION.md

## Startup scripts
dev: concurrently server/client; dev:server: tsx server.ts; dev:client: vite; start: node server.ts --prod; build: vite build; test: tsx --test src/utils/*.test.ts.

## Backend entry point
server.ts (Express app).

## Current environment-loading behavior
No dotenv.config in source. .env not auto-loaded.

## dotenv installed
Yes dependency.

## Node --env-file compatibility
Node 26 supports --env-file. Could use `node --env-file=.env` but tsx wraps. Safer to add dotenv.config() at top of server.ts in future task.

## Recommended implementation
Add `import 'dotenv/config'` at top of server.ts (and test bootstrap) without changing dependencies.

## Exact files to change
server.ts, test setup (if any). No changes now.
