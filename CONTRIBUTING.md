# Contributing

## Environment

Node 18+. **No dependencies, no build step.**

```bash
node --test test/*.test.mjs     # 30 tests
node bin/guardrail.mjs eval     # 21 labelled cases, must all pass
node bin/guardrail.mjs fixtures # 7 path-PII cases
```

## Before you change a rule

1. **Add the self-test first.** Every rule needs a positive case, a false-positive case, and (where relevant) the
   `prepare`-channel exception. A rule without tests is a liability.
2. **Keep the table declarative.** Rules are data + pure functions in `src/rules.mjs`; no I/O, no `node:` imports.
3. **Never default to allow on error.** Rule faults must fail closed.
4. **Dry-run stays the default.** Adoption depends on people calibrating false positives before enforcing.
5. **No client-specific names in this repository.** Protected paths and allow-lists belong in `state/`, not in code.

## Commits

- One change per commit; explain *why* in the body.
- Behaviour changes update tests, the benchmark corpus, and the README changelog.
- Update both `README.md` and `README.en.md` for documentation changes.

## Adding a rule

1. Add the rule object to `RULES` in `src/rules.mjs` (id, action, title, why, match, reason).
2. Add cases to `fixtures/rules-corpus.json` and, if the rule reads paths, to `fixtures/pii-path.json`.
3. Run the three commands above; all must exit 0.
