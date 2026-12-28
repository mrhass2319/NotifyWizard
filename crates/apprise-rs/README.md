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

## Tier 2 services

Tier 2 ports nearly every network-capable upstream plugin, grouped by folder under `src/services/`:

| Folder | Services |
|---|---|
| `chat/` | Bale, Beepo, Zoho Cliq, Delta Chat, DingTalk, Feishu, Flock, Fluxer, GroupMe, Guilded, HumHub, KOOK, Lark, LINE, Max, Nextcloud, Nextcloud Talk, OneBot, QQ, Revolt, RingCentral, Ryver, SOGS, Stackfield, Twist, Webex Teams, WeChat, WeCom Bot, Zoom |
| `social/` | Bluesky, Mastodon, Misskey, Nostr, Reddit, Twitter/X, Instagram, Threema, Viber, VK, KakaoTalk, Zalo, WhatsApp, WAHA, Whapi, Evolution, Wayvz, WxPusher, Youlmk, Emby, Jellyfin, Kodi, Enigma2, Synology Chat, LaMetric, CallMeBot |
| `push/` | AnyPush, Apprise API, Chanify, EchoNotify, Gorush, Hook2Push, Join, Notica, Notifiarr, Notifico, Notifly, NotifyApp, OneSignal, Kumulos, OPush, Parse Platform, Pinglet, Pingram, Prowl, PushDeer, Pushed, Pushjet, PushMe, PushPlus, Pushsafer, PushWard, Pushy, ServerChan, SimplePush, Spug Push, Streamlabs, Techulus Push, WirePusher, WPush |
| `ops/` | Better Stack, FireHydrant, GoAlert, iLert, incident.io, Jira, Opsgenie, OpsiMate, PagerTree, SIGNL4, Spike, Splunk On-Call, Squadcast, TeamPager, xMatters, Pingaling, Flowtriq, GitHub, Vikunja, Taskade, LFGAlarm, SelfPing, DAPNET, Trigv, NowLark, Lauther, Amonit, IFTTT, SignalGrid, CallMeMCP, NextMsg, Dot |
| `sms_a/` | Azure Communication Services, Africa's Talking, ArabyBot, BulkSMS, BulkVS, BurstSMS, ClawdCall, Clickatell, ClickSend, CM, D7 Networks, EasySendSMS, 800.com, Exotel, FarazSMS, 46elks, Free Mobile, Gupshup, httpSMS, Infobip, Kaleyra, Kavenegar, MessageBird, MobileMessage, MSG91 |
| `sms_b/` | Notifyre, Octopush, Plivo, Seven, SFR, Sinch, SMSC, SMSEagle, SMS Manager, SMSTunnel, SpareText, Telesign, Telnyx, Teltonika, TextBee, Twilio, Unlimited Messaging, VoIP.ms, Vonage, SerwerSMS, Supabird, TDComms, Sequenzy |
| `cloud/` | Brevo, MailerSend, Mailgun, Postmark, Resend, SendGrid, SendPulse, SparkPost, SMTP2GO, Groundmail, AWS SES, AWS SNS, AWS WhatsApp, Office 365 / Graph, FCM, Web Push (VAPID) |
| `proto/` | Remote syslog (`rsyslog`), MQTT 3.1.1, IRC, XMPP, Growl (GNTP), AMQP 0-9-1, SMPP, APRS-IS |

Non-HTTP protocols use `proto/net.rs`. It resolves the address and applies the same egress policy as HTTP to every resolved IP, then connects only to that vetted IP. Connections use timeouts and rustls TLS with webpki roots, and certificate verification can't be disabled.

**Not ported, by design:** these plugins only make sense on a desktop, not on a server hub.
- Local desktop and OS notifications: `dbus`, `glib`, `gnome`, `macosx`, `windows`, `swiftdialog`.
- Local hardware and printing: `blink1`, `cups`, `ipp`.
- Local syslog socket: `syslog`.

## Differences from Apprise

- Cloud metadata IPs are blocked even when private egress is allowed.
- `msteams://` maps to Workflows (legacy Office 365 connectors are retired).
- Slack and Rocket.Chat support webhook mode only; Matrix supports rooms, not
  direct messages; attachments are not supported by any service.
- Invalid targets (phone numbers, emails, ids) make the URL fail to parse instead
  of being silently dropped.
- Plain-HTTP upstream endpoints were upgraded to HTTPS where the provider supports
  it (e.g. Kavenegar, DAPNET).
- Jira/Opsgenie keep no local state: each alert gets an alias, which is then
  used for follow-up actions.
- FCM OAuth takes the service-account key inline (`?email=&key=` or `?keyjson=`)
  because the hub cannot read server files.
- Web Push takes the subscription inline (`?sub=`).
