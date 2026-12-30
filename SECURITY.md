# Security Policy

- **100% Zero-Egress & Zero Dependencies:** Never transmits unpatched CVE, PURL, or incident details over any network.
- **Strict Workspace Path Jail:** Uses `fs.realpathSync` to reject path traversal and symlink escapes outside `$GITHUB_WORKSPACE` (`exit 2`).
- **Deterministic SHA-256 Evidence Digest:** Computes a local 64-hex SHA-256 digest embedded in both ENISA SRP JSON and OASIS CSAF 2.0 VEX revision history.

Report vulnerabilities to `support@liebreichsoftware.com` (48h acknowledgment).
