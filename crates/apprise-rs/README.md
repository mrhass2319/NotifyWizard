# apprise-rs

Rust-native notification engine that understands
[Apprise](https://github.com/caronc/apprise) notification URLs. No Python is
executed; service behaviour is ported (see `NOTICE`).

```rust
let transport = apprise_rs::Transport::new(apprise_rs::EgressPolicy::default())?;
let notifier = apprise_rs::parse("ntfys://ntfy.sh/alerts")?;
let outcome = notifier.send(&transport, &message).await;
```

## Security model

- Every request goes through `Transport`, which resolves the host, refuses
  loopback/private/link-local/CGNAT/ULA/multicast addresses unless
  `allow_private`, always refuses cloud metadata addresses, enforces
  `allowed_hosts` for self-hosted targets and pins the vetted IPs (no DNS
  rebinding). Redirects are never followed; response size is capped.
- HTTPS only; plain `http` only for approved private, self-hosted hosts.
- SMTP requires TLS (implicit or STARTTLS); plaintext `mailto://` is upgraded
  to required STARTTLS.
- Secrets are held in `SecretString`, masked in `redacted_url()` and scrubbed
  from failure reasons.

## Services (feature `tier1`, default)

| Service | Schemas |
|---|---|
| Email | `mailto`, `mailtos` |
| Discord | `discord`, `https://discord.com/api/webhooks/...` |
| Slack (webhook) | `slack`, `https://hooks.slack.com/services/...` |
| MS Teams Workflows / Power Automate | `workflow`, `workflows`, `msteams` |
| Telegram | `tgram` |
| Matrix | `matrix`, `matrixs` |
| ntfy | `ntfy`, `ntfys` |
| Gotify | `gotify`, `gotifys` |
| Pushover | `pover` |
| Pushbullet | `pbul` |
| Signal API | `signal`, `signals` |
| Mattermost | `mmost`, `mmosts` |
| Rocket.Chat (webhook) | `rocket`, `rockets` |
| Google Chat | `gchat`, `https://chat.googleapis.com/...` |
| Home Assistant | `hassio`, `hassios` |
| JSON / Form / XML webhooks | `json(s)`, `form(s)`, `xml(s)` |
| Zulip | `zulip` |
| Bark | `bark`, `barks` |
| PagerDuty | `pagerduty` |

`apprise_rs::services()` returns the compiled-in catalog with example URLs.

## Differences from Apprise

- Cloud metadata IPs are blocked even when private egress is allowed.
- `msteams://` maps to Workflows (legacy Office 365 connectors are retired).
- Slack and Rocket.Chat support webhook mode only; Matrix supports rooms, not
  direct messages; attachments are not supported.
