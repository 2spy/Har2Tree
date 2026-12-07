---
name: har2tree-blocks
description: Compile raw .har files into compact .htree flow graphs with har2tree, then decompose them into reusable typed API workflow blocks without inventing headers or hidden client-side fields.
---

# Har2Tree → Reusable Workflow Blocks

## Step 1: Compile the HAR deterministically

Never read raw `.har` files directly with an LLM. Always compile them first with `har2tree`:

```bash
har2tree parse <capture.har> -out-dir <output_dir>
# Optional: filter to specific target domains
har2tree parse <capture.har> -hosts "api.example.com,auth.example.com" -o flow.htree
```

## Step 2: Read the `.htree` file

Inspect:
- `@hosts` and `@profile P0..Pn` (exact browser header templates)
- `@inputs` (parameterized user inputs `{{IN:...}}`)
- `@tree` (requests `R1..Rn`, `parent=[...]`, `order=[...]`, `hdr+`, `cookie`, `req.*`, `res.*`, `out`)
- `@opaque_summary` (fields that could NOT be linked to any prior HTTP response)

## Step 3: Decompose into Reusable Blocks (`blocks/*.yaml`)

Group related requests (`R_i..R_j`) into modular, reusable blocks (e.g. `auth.login`, `catalog.poll`, `cart.add`, `order.submit`) with strict contracts:

```yaml
block: auth.login
refs: [R1, R2]
inputs:
  - name: email
    source: "{{IN:email_1}}"
  - name: password
    source: "{{IN:password_1}}"
outputs:
  - name: session_id
    from: R1.cookie[sid]
  - name: access_token
    from: R2.json[access_token]
generated_fields:
  - target: R2.hdr[x-request-id]
    generator: uuid4
  - target: R2.json[ts]
    generator: unix_ms
opaque_dependencies:
  - target: R2.json[client_sig]
    meta: "len=64,charset=hex,H=3.91"
    action: "REQUIRES_CLIENT_INSPECTION"
success:
  - R2.status == 200 and R2.json.ok == true
```

## Hard Rules (Never Violate)

1. **Never fabricate headers or reorder them**: always reference the `@profile` and exact `order=[...]` from `.htree`.
2. **Never guess `{{OPAQUE:...}}` fields**: explicitly list them under `opaque_dependencies` as requiring client-side inspection or external provider input.
3. **Preserve exact correlation edges**: every `{{EXT:Ri.kind[path]}}` in `.htree` must map to an explicit extractor between steps or block `inputs`/`outputs`.
