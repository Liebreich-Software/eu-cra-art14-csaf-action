# EU CRA Art. 14 ENISA SRP & OASIS CSAF 2.0 VEX — Zero-Egress GitHub Action & CLI

[![CI — EU CRA Art. 14 ENISA & CSAF 2.0 VEX Action](https://github.com/Liebreich-Software/eu-cra-art14-csaf-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Liebreich-Software/eu-cra-art14-csaf-action/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Install%20Action-238636.svg)](https://github.com/marketplace/actions/eu-cra-art-14-enisa-csaf-2-0-vex-gate)

> **EU Cyber Resilience Act (`Reg. (EU) 2024/2847`, Art. 14 — Mandatory Reporting in Force Since 11 September 2026)**
> Automated PSIRT CI validator & artifact generator for **Art. 14(1)–(2) Actively Exploited Vulnerabilities** (`24h` Early Warning · `72h` Notification · `14d` post-fix Final Report) and **Art. 14(3)–(4) Severe Security Incidents** (`24h` · `72h` · `1-Month` Final Report) — emits valid **OASIS CSAF 2.0 VEX** (`csaf-2.0-vex.json`), **ENISA SRP JSON** (`enisa-srp.json`), **CWE-1236 safe CSV**, and a deterministic **SHA-256 integrity digest** with **0 runtime dependencies** and **0 network egress**.

- **Interactive Zero-Egress Browser CRA Art. 14 Generator (`connect-src 'none'`):** [liebreichsoftware.com/tools/eu-cra-art14-enisa-report/](https://liebreichsoftware.com/tools/eu-cra-art14-enisa-report/)
- **Continuous IDE & CI SBOM / CRA Guard (`v1.0.1 .vsix`, `€29/mo` Team / `€79/mo` Org · Final Prices per § 19 UStG):** [liebreichsoftware.com/apps/sbom-cra-guard/](https://liebreichsoftware.com/apps/sbom-cra-guard/) · [Canonical CRA SBOM Action (`cra-sbom-guard-action@v1`)](https://github.com/Liebreich-Software/cra-sbom-guard-action)

---

## Quick Start (GitHub Actions)

```yaml
name: EU CRA Art. 14 PSIRT & CSAF 2.0 VEX Gate

on:
  push:
    paths: ["security/advisories/**"]
  workflow_dispatch:

jobs:
  cra-art14-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate CRA Art. 14 Clocks & Emit CSAF 2.0 VEX + ENISA SRP
        id: cra14
        uses: Liebreich-Software/eu-cra-art14-csaf-action@v1
        with:
          input-file: examples/valid_psirt_vuln_advisory.json
          output-dir: cra-art14-dossier
          fail-on-overdue: "true"
          fail-on-incomplete: "true"

      - name: Upload Signed-Digest CRA Art. 14 Dossier
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: cra-art14-dossier
          path: cra-art14-dossier/
```

---

## Local CLI Usage (Zero Network, Zero Install)

```bash
# Validate a 100% complete PSIRT vulnerability advisory and emit CSAF 2.0 VEX + ENISA SRP
node src/cli.js --input examples/valid_psirt_vuln_advisory.json --now-utc "2026-12-30T04:00:00Z"

# Verify fail-closed RED CI gate (exits 1 when 24h/72h clock is OVERDUE or mandatory fields missing)
node src/cli.js --input examples/overdue_and_incomplete_advisory.json --now-utc "2026-12-30T04:00:00Z"
```

---

## Security & Zero-Egress Architecture

- **Never leaks 0-day vulnerability details to third-party SaaS:** `0` runtime npm packages, `0` outbound HTTP/TLS calls.
- **Strict Workspace Jail (`fs.realpathSync`):** Blocks `..` traversal and symlink escapes outside `$GITHUB_WORKSPACE` (`exit 2`).
- **Exact Statutory Clock Clamping:** Handles both non-leap (`2027-02-28`) and leap-year (`2028-02-29`) `1-Month` incident deadlines plus `14d` post-fix vulnerability clocks in UTC & Brussels CET/CEST.
- **OWASP CWE-1236 Neutralization:** All CSV fields escape spreadsheet formula triggers.

---

## Legal Notice

Deterministic PSIRT technical dossier generator — **not** legal or regulatory counsel (§ 2 RDG). Licensed under [Apache-2.0](LICENSE).
