# Contributing to OmniREA

Thank you for contributing to **OmniREA**! Contributions across CLI reconnaissance modules, parity checks, domain playbooks, tests, and documentation are welcome.

## How to Contribute

### 1. Reporting Issues
- Check [existing issues](https://github.com/yashh1323/omnirea/issues) first to avoid duplicates.
- Use the [Bug Report](https://github.com/yashh1323/omnirea/issues/new?template=bug_report.md) or [Feature Request](https://github.com/yashh1323/omnirea/issues/new?template=feature_request.md) template.
- For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue.

### 2. Development Setup
Clone the repository and run the automated test suite (`node:test`):

```bash
git clone https://github.com/yashh1323/omnirea.git
cd omnirea
npm test
```

### 3. Running Benchmarks
Reproduce local JSON timings and head-to-head REA MCP comparisons on your machine:

```bash
npm run bench
npm run bench:compare
```

### 4. Adding or Updating Playbooks
- Domain playbooks live in `playbooks/` using numbered snake_case names (`01_getting_started.md` through `16_mcp_and_agent_toolchains.md`).
- Keep every playbook aligned with the Tri-Bucket Deliverable Format:
  - **Confirmed Facts**: Directly observed in binary bytes, headers, AST, or runtime traces with offsets/evidence IDs.
  - **Inferences**: Hypotheses deduced from observed patterns or call graphs.
  - **Residual Unknowns**: Unverified code paths, packed blobs, or unresolved gaps.

### 5. Pull Request Guidelines
1. Fork the repository and create a focused branch (`git checkout -b fix/my-improvement`).
2. Keep every benchmark claim reproducible via `npm run bench` or `npm run bench:compare` — never add unmeasured estimates.
3. Ensure `npm test` passes with zero failures across all test cases.
4. Verify no personal access tokens, credentials, or machine-local paths are committed.

## Code of Conduct
Please review and follow our [Code of Conduct](CODE_OF_CONDUCT.md).
