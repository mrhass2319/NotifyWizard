# Security Policy

NotifyWizard handles credentials for your media stack and notification services, so we take security reports seriously.

## Supported versions

| Version | Supported |
|---|---|
| Latest release (`0.1.x`) | ✅ security fixes |
| Older releases | ❌ upgrade to the latest release |

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for security problems.**

Report privately through **[GitHub Private Vulnerability Reporting](https://github.com/mrhass2319/NotifyWizard/security/advisories/new)** (*Security → Report a vulnerability*).

Please include:

- the affected version or commit and your deployment mode (systemd, Docker, TLS mode);
- a description of the issue and its impact;
- steps to reproduce or a proof of concept;
- any suggested fix or mitigation.

### What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment and severity (CVSS) | within 7 days |
| Fix or mitigation for critical/high issues | within 30 days |
| Public advisory and CVE (if applicable) | when the fix is released |

We will credit reporters in the advisory unless you prefer to remain anonymous. Good-faith research that respects user privacy and avoids service disruption is welcome, and we will not pursue legal action against it.

## Scope

In scope: the `notifywizard` binary (hub, connector, apprise-rs, tls-server, objstore and the other crates), the installer, systemd units, Docker files and release artifacts.

Out of scope: vulnerabilities in third-party apps (Sonarr, …), notification providers, and self-inflicted misconfiguration (for example, disabling TLS on a public network or setting `NOTIFYWIZARD_INSECURE_COOKIES` on a non-loopback URL).

## Verifying releases

Every release asset carries a SHA-256 checksum and a Sigstore-backed build-provenance attestation:

```bash
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify notifywizard-<version>-linux-<arch>.tar.gz --repo mrhass2319/NotifyWizard
```

## Security design

The threat model, encryption-at-rest design, key rotation and hardening guidance are on the [Security Model](https://github.com/mrhass2319/NotifyWizard/wiki/Security-Model) wiki page.
