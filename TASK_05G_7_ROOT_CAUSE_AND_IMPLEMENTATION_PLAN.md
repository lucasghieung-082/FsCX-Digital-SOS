# TASK_05G_7_ROOT_CAUSE_AND_IMPLEMENTATION_PLAN.md

## 1. Confirmed root causes
- safeFetch uses fetch with URL validation only; DNS resolution not pinned to socket (DNS rebinding window).
- No total timeout; relies on caller AbortSignal.
- No streaming size enforcement; Content-Length not checked.

## 2. Recommended implementation
- Use Node http/https with custom lookup validating IP and connecting to validated IP while setting Host and TLS servername.
- Add AbortController with total timeout covering DNS+connect+headers+body.
- Stream response with running byte counter and destroy on exceed.

## 3. Remaining uncertainties
- TLS cert validation with IP connection and SNI hostname requires servername option.
- Dependencies: none (Node built-in).

## 4. Proceed without fixes?
No for high-security guarantee; can proceed with documented limitations.
