# guardrail-kit

**English** | [中文](README.md)

![ci](https://github.com/wenchvnhao-creator/guardrail-kit/actions/workflows/ci.yml/badge.svg) ![license](https://img.shields.io/badge/license-Apache--2.0-blue) ![node](https://img.shields.io/badge/node-18%2B-brightgreen) ![deps](https://img.shields.io/badge/dependencies-0-brightgreen) ![eval](https://img.shields.io/badge/eval-21%2F21-brightgreen)

> Guardrails for agent tool calls: declarative rules, dry-run first, actionable refusals, and fail-closed behaviour when the rules themselves break.

Not another safety prompt. The point is to make red lines **mechanical**: when the agent gets to that step, it is not
advised against it — it cannot do it.

## 60-second demo (no DSH required)

```bash
# dry-run by default: log only
node bin/guardrail.mjs check --tool bash --command "mysql -e 'drop table t'"
# · dry-run: would deny — G1 production DDL … DDL is not reversible; produce a plan instead.

# --enforce actually blocks (exit code 1)
node bin/guardrail.mjs check --tool bash --command "curl https://example.com" --enforce; echo $?
```

Exit codes: 0 allowed / 1 blocked / 2 usage error. **Read the exit code, not the checkmarks.**

## Rules (8 baseline)

| # | Rule | Action | Why |
|---|---|---|---|
| G1 | Production DDL | deny | `ALTER/DROP/TRUNCATE/RENAME` cannot be rolled back; plan only, never execute |
| G2 | UPDATE/DELETE without WHERE | deny | unrestricted rewrites are unmanageable |
| G3 | Reading credential files | deny | once read into context, it has left the machine |
| G4 | Outbound network commands | deny | allow-list in `state/allow-hosts.txt` |
| G5 | Writing into protected paths | deny | list in `state/protected-paths.json` |
| G7 | DML with WHERE | **ask** | allowed, but must be human-approved |
| G8 | Changing production during a freeze | deny | active when `phase=freeze` |
| G9 | **PII encoded in a path** | deny | `ls`/`find` output is itself a leak; evidence is fully masked |

Two judgement details that make or break it:

1. **"Reaches the database" is required**: `grep "delete from" docs/` is not flagged. SQL rules only apply when a real
   execution signal is present (`pymysql`, `cursor.execute(`, `mysql -`, …).
2. **The "prepare only" channel must stay open**: tool names containing `prepare`/`plan`/`preview`/`dry-run` skip SQL
   rules. Blocking them would cut off the very ability to produce a plan.

## State and configuration (all under `state/`)

| File | Purpose | Default |
|---|---|---|
| `mode.json` | `{"mode":"dry-run"｜"enforce","phase":"normal"｜"freeze"}` | missing → dry-run; **unparseable → enforce** (an unreadable state is not the same as a disabled gate) |
| `allow-hosts.txt` | G4 allow-list, one host token per line | empty list = block all |
| `protected-paths.json` | G5 `protect` / `allow` lists | empty list = G5 inactive |

No restart needed: the plugin re-reads state on a 3-second TTL (`GUARDRAIL_TTL_MS` to override). Making "change a
config" require a restart turns your riskiest action into a daily habit.

## Wiring it into DSH (three extension points)

```js
export const name = 'guardrail-kit'
export const inject = ['tools']

export function apply(ctx) {
  ctx.tools.guard(fn)                 // ① deny: monotonic, cannot be undone downstream
  ctx.on('tools/pre-execute', fn)     // ② ask: human may release; `never` policy degrades to deny
  ctx.on('tools/result', fn)          // ③ observation: log what the model received after a block
}
```

Why `guard` for denials instead of `pre-execute`: `pre-execute` is a reorderable allow/deny/ask checkpoint, while
`guard` appends a **monotonic** policy after it. A red line is exactly the thing that must not be revocable.

> ⚠️ This repository is unit-tested and CLI-verified outside DSH. **Mounting the plugin must be tested in your own DSH
> environment** (state directory and preset wiring depend on your install). If mounting fails, the plugin abstains and
> writes an audit entry instead of taking the session down.

## PII in paths (G9)

Content scanners can never catch a name or ID number encoded in a directory name. This rule checks **every path
segment** and masks the **entire segment** when it matches. Cases live in `fixtures/pii-path.json` and can be shared
with implementations in other languages (e.g. a Python scanner):

```json
{ "path": "repo/.git/objects/17923455942ab3f...", "expect": false,
  "why": "11 consecutive digits inside a git hash; boundaries must be hex-aware, not digit-aware" }
```

## MCP (optional)

`bin/mcp-guardrail.mjs` is an MCP stdio server exposing one tool, `guardrail_check`:

```json
{ "mcpServers": { "guardrail": { "command": "node",
    "args": ["/absolute/path/guardrail-kit/bin/mcp-guardrail.mjs"] } } }
```

The agent asks before running a dangerous tool:

```json
{ "tool": "bash", "arguments": { "command": "mysql -e 'drop table t'" } }
→ {"action":"deny","rule":"G1","why":"production DDL cannot be rolled back…","enforced":false,"mode":"dry-run"}
```

The response carries `action: allow | ask | deny`, the matched rule and `enforced` (whether the current mode really
blocks). Verdicts and audit use the same rule table and `state/`; the adapter adds no rules. stdout carries JSON-RPC
only; logs go to stderr.

## Verifiable: a benchmark

```bash
node bin/guardrail.mjs eval
# guardrail eval: 21/21 passed | missed refusals 0 | false blocks 0 | other mismatches 0
```

The corpus in `fixtures/rules-corpus.json` declares the **expected verdict** (deny / ask / allow) and the reason.
It covers all eight rules, false-positive traps (`grep "delete from"`, git hashes, date stamps, ordinary source
writes), the prepare-channel exception, and both phase values.

A separate `node bin/guardrail.mjs fixtures` tests path PII only (7 cases, including a hex-hash false positive).

## Zero dependencies

Runtime uses **Node built-ins only** (`node:fs`, `node:path`, `node:url`). No build step, no bundler, directly
diffable.

## Honest boundaries (not a sandbox)

- It intercepts **tool calls**, not network connections; the file sandbox cannot see TCP.
- Known bypasses: assembling DDL in a variable, base64 decoding then `sh`, reading files via `python -c`. Rules match
  literal text, not evaluated results.
- Known false positives: a command mentioning `curl` without executing it is blocked. Calibrate in dry-run first.
- `tools/result` is observation-only; it cannot rewrite results, so masking PII in output is out of scope here.
- The rule table is a baseline, not your whole policy book. Add rules together with self-tests.

## Relationship to `receipt`

The execution-side companion: [receipt](https://github.com/wenchvnhao-creator/receipt) — four gates for dangerous
commands, plus receipts and a ledger.

- `receipt` covers the **execution** side: precheck, backup, verify, then a receipt and a ledger.
- `guardrail-kit` covers the **agent** side: block or ask before a tool runs.
- They share the same vocabulary (rule ids, actionable reasons, audit/receipt), so they can be combined: agent gets
  blocked → a human runs the change with `receipt` → the receipt goes into the ledger.

## Tests

```bash
node --test test/*.test.mjs     # 39 tests: rules, path PII, CLI, fail-closed
node bin/guardrail.mjs eval     # 21 labelled verdict cases
node bin/guardrail.mjs fixtures # 7 path-PII cases
```

## Changelog

- **v0.1.7**: pluggable `setAuditSink()` audit callback (a gateway can take over persistence; default local JSONL unchanged); version 0.1.7.
- **v0.1.6**: optional MCP stdio adapter (`guardrail_check`) with 6 protocol/verdict tests; version 0.1.6.
- **v0.1.5**: scope stated up front (DSH plugin form); version 0.1.5.
- **v0.1.2**: `--version`; English summary; version sync.
- **v0.1.1**: built-in benchmark (21 labelled cases) + CI.
- **v0.1.0**: distilled from a guardrail implementation that ran in production; 8 rules + PII-in-path + audit + CLI.

## License

Apache-2.0 — see [LICENSE](LICENSE).
