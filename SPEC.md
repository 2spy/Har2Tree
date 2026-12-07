# `.htree` Format Specification (`HTREE/2`)

`.htree` is a compact, deterministic, LLM-optimized intermediate representation compiled from raw HTTP Archive (`.har`) captures.

## Design Goals

1. **100×–1000× token reduction**: a 150 MB `.har` compiles into ~15–200 KB of structured signal.
2. **Exact HTTP wire fidelity**: preserves HTTP version (`[h1.1]`, `[h2]`, `[h3]`), exact header names, exact header wire order (`order=[...]` including HTTP/2 pseudo-headers), deduplicated `@base_headers` + `@profile` deltas, and lossless per-host cookie jar deltas (`cookie=same(...)` / `cookie+(vs ...)`).
3. **Explicit dependency tree**: every dynamic value propagated from a prior response (`Set-Cookie`, `Location` redirects, response headers, JSON fields, HTML `<input>`/`<meta>`, embedded HTML JSON like `wire:initial-data` and `__NEXT_DATA__`, and HTML inside JSON `effects.html`) is linked as a typed edge (`{{EXT:R5.html_json[...]}}`).
4. **JSON subtree deduplication**: large repeated JSON objects across sequential requests collapse to `{{SAME:R8.req.serverMemo.config}}` so trailing payload fields are never truncated away.
5. **Typed value classification & automatic PII redaction**:
   - `{{EXT:Ri.kind[path]}}` — deterministically correlated from an earlier response `Ri`
   - `{{GEN:uuid4}}`, `{{GEN:unix_ms}}`, `{{GEN:unix_s}}`, `{{GEN:iso8601}}` — standard client-generated formats
   - `{{IN:email_1}}`, `{{IN:password_1}}`, `{{IN:ip_1}}`, `{{IN:name_1}}` — redacted user inputs, credentials, and IPs
   - `{{TOK:name_N}}` — consistent symbolic ID for server tokens/cookies
   - `{{OPAQUE:len=64,charset=hex,H=3.92}}` — unexplained high-entropy values flagged explicitly so LLMs never hallucinate them

## Grammar Overview

```text
# HTREE/2
@meta source="capture.har" total_entries=108 kept=12 dropped_assets=30 dropped_noise=66 dropped_failed=0 dropped_host=0 hosts=2
@hosts H0=auth.example.com H1=api.example.com

@base_headers
  user-agent: Mozilla/5.0 ...
  accept-encoding: gzip, deflate, br, zstd
  accept-language: en-US,en;q=0.9

@profile P0 extends=@base_headers
  accept: application/json
  sec-fetch-mode: cors
  sec-fetch-site: same-origin

@inputs
  {{IN:email_1}} type=email seen_in=[R2.req.email]
  {{IN:password_1}} type=password seen_in=[R2.req.password]
  {{IN:ip_1}} type=ip seen_in=[R2.hdr.x-forwarded-for]

@tree
R1 GET H0/login [h2] -> 200 (45ms, text/html, 128B)
  profile=P0 order=[:method,host,user-agent,accept]
  out:
    R1.cookie[sid] = {{TOK:sid_1}}
    R1.html[csrf_token] = {{TOK:csrftoken_2}}

R2 POST H0/api/login [h2] -> 200 (130ms, application/json, 84B) parent=[R1]
  profile=P0 order=[host,user-agent,accept,x-csrf-token,x-request-id,cookie]
  hdr+:
    x-csrf-token: {{EXT:R1.html[csrf_token]}}
    x-request-id: {{GEN:uuid4}}
  cookie:
    sid: {{EXT:R1.cookie[sid]}}
  req.json: {"client_sig":"{{OPAQUE:len=64,charset=hex,H=4.00}}","email":"{{IN:email_1}}","password":"{{IN:password_1}}","ts":"{{GEN:unix_ms}}"}
  res.json: {"access_token":"{{TOK:accesstoken_3}}","ok":true}
  out:
    R2.json[access_token] = {{TOK:accesstoken_3}}

@opaque_summary
  R2.req.client_sig: len=64,charset=hex,H=4.00 (not in prior responses -> likely client-side JS/crypto)
```
