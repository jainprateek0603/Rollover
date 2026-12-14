## Summary

<!-- What does this change and why? Link the issue it fixes (Fixes #123). -->

## How it was tested

<!-- Commands run and results; for classification changes, corpus results
(corpus/verify.py, corpus/evaluate*.py) or the real firmware it was checked on. -->

## Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` pass
- [ ] `cargo test --workspace --locked` passes
- [ ] New or changed rules: `docs/RULES.md` and the regenerated `docs/rule-reference.md` are updated
- [ ] Report types changed: `schema/report.schema.json` regenerated (`ROLLOVER_UPDATE_SCHEMA=1 cargo test -p rollover-model`)
- [ ] User-visible change: `CHANGELOG.md` ("Unreleased") updated
- [ ] No firmware images or other files I may not redistribute are included
