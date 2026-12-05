# TASK 05G — IMPLEMENT SHARED SAFE HTTP CLIENT

The TASK 05F design is approved for a limited first implementation phase.

Implement a shared safe HTTP request abstraction in the existing DIGITAL SOS backend.

## 1. Scope

Implement the shared safeFetch layer only.

Do not migrate all threat-intelligence providers in this task.

Do not remove or replace existing provider fetch calls yet.

## 2. Security requirements

The implementation must:

- Validate the initial URL.
- Allow only HTTP and HTTPS.
- Reject localhost, private, loopback, link-local and cloud metadata destinations.
- Validate every redirect destination before issuing the next request.
- Use manual redirect handling.
- Enforce a strict redirect count limit.
- Detect redirect loops.
- Enforce request timeouts.
- Enforce response-size limits while reading the response.
- Prevent API keys, Authorization headers and sensitive credentials from leaking across origins.
- Preserve safe provider-specific headers.
- Handle IPv4 and IPv6 correctly.

## 3. DNS and connection security

Do not claim DNS-rebinding protection merely because DNS is resolved before fetch.

Inspect the available Node.js HTTP networking capabilities and existing project dependencies.

Choose a design that ensures the actual outbound connection uses an IP address that has been validated, while preserving the original hostname for TLS certificate validation and HTTP Host behavior.

If this cannot be guaranteed safely with the existing networking stack, document the limitation and do not claim complete protection.

Do not introduce an unreviewed dependency or weaken existing SSRF protections.

## 4. Tests

Add dedicated tests for:

- Public HTTP and HTTPS destinations.
- Private IPv4 destinations.
- Loopback and link-local destinations.
- IPv6 private and loopback destinations.
- Cloud metadata destinations.
- Redirect to unsafe destinations.
- Multiple redirect chains.
- Redirect loops and excessive redirects.
- DNS resolution failures.
- Timeout.
- Oversized responses.
- Cross-origin Authorization header isolation.
- Same-origin redirects.
- Error normalization.

Use mocked networking where appropriate. Do not send requests to real internal or metadata services.

## 5. Code quality

- Follow existing TypeScript and project architecture.
- Avoid unnecessary dependencies.
- Keep the abstraction independently testable.
- Preserve existing application behavior.
- Do not modify environment files.

## 6. Verification

Run TypeScript, lint, the complete test suite and production build.

Create TASK_05G_SAFE_FETCH_IMPLEMENTATION_REPORT.md containing:
- Exact changed files.
- Architecture and connection-security explanation.
- Test names and results.
- Dependency changes, if any.
- Known limitations.
- Verification results.

## Restrictions

Do not migrate provider fetch calls yet.
Do not modify .env or .env.example.
Do not modify Vercel settings.
Do not deploy.
Do not expose secrets.
All code and report content must be in English.

Do not claim DNS-rebinding protection unless the actual connection mechanism proves it.