## Summary

<!-- What changes, and which roadmap item or issue it addresses. -->

## Security and privacy impact

<!-- Changes to defaults, enforcement, audit fields or trust boundaries. Write "None" if there are none. -->

## Test plan

- [ ] `python3 -m unittest discover -s tests`
- [ ] `ruff check mcpsentry tests scripts`
- [ ] Security-boundary changes have benign, adversarial and failure cases
- [ ] Errors, logs and audit events carry no payloads
- [ ] Documentation and `CHANGELOG.md` match the new behavior
- [ ] Fixtures are synthetic; no credentials, private configurations or local state
