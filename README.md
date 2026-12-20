# gitguard

[![npm version](https://img.shields.io/npm/v/@farryq/gitguard.svg)](https://www.npmjs.com/package/@farryq/gitguard)
[![CI](https://github.com/farryq/gitguard/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/gitguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency local **Git Repository Hygiene & `.gitignore` Security Auditor** — catches missing `.env`/`*.pem` ignores, committed `.env`/private keys, `http.sslVerify = false`, and missing `LICENSE` with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/gitguard --demo
npx @farryq/gitguard . --sarif --output gitguard.sarif
```

## License
MIT
