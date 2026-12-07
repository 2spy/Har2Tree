---
name: har2tree
description: Always use har2tree whenever the user shares, references, or asks to analyze, reverse-engineer, replay, or turn a .har (HTTP Archive) capture into code or reusable workflow blocks. Never read raw .har files directly.
---

# Har2Tree Workflow (Gemini / Antigravity & Claude Code)

Whenever a user provides a `.har` file path or asks to analyze HTTP traffic from a HAR capture:

1. **NEVER read the raw `.har` file directly** (HARs are often 15–500 MB of noise and raw PII).
2. **Call the `har2tree_parse` MCP tool** (or run `har2tree parse <file.har> -auto-host -o /tmp/flow.htree` in the terminal if MCP is not loaded yet):
   - Default to `auto_host: true` to isolate the primary application domain cleanly.
   - Pass `with_js: true` whenever `@opaque_summary` lists client-side values or you need to inspect how the frontend builds API requests/headers.
   - Use `hosts: "domain1,domain2"` if the flow spans multiple specific domains (e.g. site + auth/PSP).
3. **Inspect the compiled `HTREE/2` output**:
   - `@base_headers` & `@profile P0..Pn` + `order=[...]` give exact HTTP versions (`[h1.1]`/`[h2]`/`[h3]`) and exact header wire order.
   - `parent=[R1,R2]` and `{{EXT:Ri.kind[path]}}` give exact deterministic token/cookie/redirect/HTML-JSON dependencies.
   - `{{GEN:uuid4}}` / `{{GEN:unix_ms}}` identify client-generated values.
   - `{{IN:...}}` are redacted user inputs/credentials/IPs — parameterize them in generated code.
   - `{{OPAQUE:...}}` & `@opaque_summary` flag unexplained high-entropy client-side values — **never fabricate or guess how they are computed**; call `har2tree_js` to locate the exact JS snippet or report them explicitly.
4. **If asked to produce reusable workflow blocks (`hblocks/1`)**:
   - Group related requests (`R1..Rn`) into modular blocks (`auth.login`, `catalog.check`, `cart.add`, etc.).
   - Always verify your JSON with `har2tree_validate` (or `har2tree validate blocks.json -har <file.har> -auto-host`) before presenting the final result.
