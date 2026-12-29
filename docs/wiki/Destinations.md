# Destinations

A **destination** is where a notification goes. NotifyWizard has two delivery engines:

| Engine | What it covers |
|---|---|
| **apprise-rs** | A Rust-native re-implementation of [Apprise](https://github.com/caronc/apprise) URL schemes: 214 services, no Python executed |
| **Resend** | HTML + text email through the [Resend](https://resend.com) API, with delivery/bounce/complaint tracking |

Create destinations under **Destinations → New**: pick a service and fill in the form, or paste an Apprise URL. Use **Test** to send a message immediately.

![Destinations list with each destination's service, redacted URL, status and test button](images/08-destinations.png)

### Building a URL

If you don't know a service's URL format, use the **[URL builder](URL-Builder)** (`/url-builder`, new in v0.2.0). Pick a service, fill in its fields, and press **Create destination from this URL**. It covers every apprise-rs service and can also take apart an existing URL for editing.

![URL builder service picker with popular services and search](images/06-url-builder.png)

![Discord URL builder with webhook id and token fields and the generated, redacted URL](images/07-url-builder-discord.png)

> [!TIP]
> Fastest check without any account: `ntfys://ntfy.sh/<random-topic>`, then open `https://ntfy.sh/<random-topic>` in a browser.

Destination URLs are **write-only** in the UI: after saving, only a redacted form is displayed.

## apprise-rs services

### Tier 1: core services

These have the deepest contract tests and are compiled in by default (feature `tier1`).

| Service | Schemas | Example |
|---|---|---|
| Email (SMTP) | `mailto`, `mailtos` | `mailtos://{user}:{password}@{domain}?to={email}` |
| Discord | `discord`, `https://discord.com/api/webhooks/...` | `discord://{webhook_id}/{webhook_token}` |
| Slack (webhook) | `slack`, `https://hooks.slack.com/services/...` | `slack://{TokenA}/{TokenB}/{TokenC}/#{channel}` |
| MS Teams Workflows / Power Automate | `workflow`, `workflows`, `msteams` | `workflows://{host}/{workflow}/{signature}` |
| Telegram | `tgram` | `tgram://{bot_token}/{chat_id}` |
| Matrix | `matrix`, `matrixs` | `matrixs://{access_token}@{host}/#{room}` |
| ntfy | `ntfy`, `ntfys` | `ntfys://{host}/{topic}` |
| Gotify | `gotify`, `gotifys` | `gotifys://{host}/{token}` |
| Pushover | `pover` | `pover://{user_key}@{app_token}` |
| Pushbullet | `pbul` | `pbul://{access_token}` |
| Signal API | `signal`, `signals` | `signal://{host}:{port}/{from_phone}/{to_phone}` |
| Mattermost | `mmost`, `mmosts` | `mmosts://{host}/{webhook_token}` |
| Rocket.Chat (webhook) | `rocket`, `rockets` | `rockets://{webhook}@{host}/#{channel}` |
| Google Chat | `gchat`, `https://chat.googleapis.com/...` | `gchat://{workspace}/{webhook_key}/{webhook_token}` |
| Home Assistant | `hassio`, `hassios` | `hassios://{host}/{long_lived_access_token}` |
| JSON / Form / XML webhooks | `json(s)`, `form(s)`, `xml(s)` | `jsons://{host}/{path}` |
| Zulip | `zulip` | `zulip://{botname}@{organization}/{token}/{stream}` |
| Bark | `bark`, `barks` | `barks://{host}/{device_key}` |
| PagerDuty | `pagerduty` | `pagerduty://{integration_key}@{api_key}` |

### Tier 2: everything else

Tier 2 ports nearly every network-capable upstream plugin. These services are contract-tested against mocks only, not live accounts.

| Category | Services |
|---|---|
| Chat | Bale, Beepo, Zoho Cliq, Delta Chat, DingTalk, Feishu, Flock, Fluxer, GroupMe, Guilded, HumHub, KOOK, Lark, LINE, Max, Nextcloud, Nextcloud Talk, OneBot, QQ, Revolt, RingCentral, Ryver, SOGS, Stackfield, Twist, Webex Teams, WeChat, WeCom Bot, Zoom |
| Social & media | Bluesky, Mastodon, Misskey, Nostr, Reddit, Twitter/X, Instagram, Threema, Viber, VK, KakaoTalk, Zalo, WhatsApp, WAHA, Whapi, Evolution, Wayvz, WxPusher, Youlmk, Emby, Jellyfin, Kodi, Enigma2, Synology Chat, LaMetric, CallMeBot |
| Mobile push | AnyPush, Apprise API, Chanify, EchoNotify, Gorush, Hook2Push, Join, Notica, Notifiarr, Notifico, Notifly, NotifyApp, OneSignal, Kumulos, OPush, Parse Platform, Pinglet, Pingram, Prowl, PushDeer, Pushed, Pushjet, PushMe, PushPlus, Pushsafer, PushWard, Pushy, ServerChan, SimplePush, Spug Push, Streamlabs, Techulus Push, WirePusher, WPush |
| Incident & ops | Better Stack, FireHydrant, GoAlert, iLert, incident.io, Jira, Opsgenie, OpsiMate, PagerTree, SIGNL4, Spike, Splunk On-Call, Squadcast, TeamPager, xMatters, Pingaling, Flowtriq, GitHub, Vikunja, Taskade, LFGAlarm, SelfPing, DAPNET, Trigv, NowLark, Lauther, Amonit, IFTTT, SignalGrid, CallMeMCP, NextMsg, Dot |
| SMS gateways (~50) | Azure Communication Services, Africa's Talking, ArabyBot, BulkSMS, BulkVS, BurstSMS, ClawdCall, Clickatell, ClickSend, CM, D7 Networks, EasySendSMS, 800.com, Exotel, FarazSMS, 46elks, Free Mobile, Gupshup, httpSMS, Infobip, Kaleyra, Kavenegar, MessageBird, MobileMessage, MSG91, Notifyre, Octopush, Plivo, Seven, SFR, Sinch, SMSC, SMSEagle, SMS Manager, SMSTunnel, SpareText, Telesign, Telnyx, Teltonika, TextBee, Twilio, Unlimited Messaging, VoIP.ms, Vonage, SerwerSMS, Supabird, TDComms, Sequenzy |
| Transactional email & cloud | Brevo, MailerSend, Mailgun, Postmark, Resend, SendGrid, SendPulse, SparkPost, SMTP2GO, Groundmail, AWS SES, AWS SNS, AWS WhatsApp, Office 365 / Graph, FCM, Web Push (VAPID) |
| Non-HTTP protocols | Remote syslog (`rsyslog`), MQTT 3.1.1, IRC, XMPP, Growl (GNTP), AMQP 0-9-1, SMPP, APRS-IS |

The full searchable catalog, with an example URL and a form for every service, is in the [URL builder](URL-Builder).

Selected examples:

```text
sendgrid://{apikey}:{from_user}@{domain}/{to_email}
ses://{from_user}@{domain}/{access_key}/{secret_key}/{region}/{to_email}
sns://{access_key}/{secret_key}/{region}/{phone_or_topic}
o365://{user}@{domain}/{tenant}/{client_id}/{client_secret}/{to_email}
mqtts://{user}:{password}@{host}/{topic}
ircs://{user}:{password}@{host}/#{channel}
rsyslog://{host}:514/user
clicksend://{user}:{apikey}@{phone}
```

### Differences from upstream Apprise

- Not ported (server hub, by design): desktop/OS notifications (`dbus`, `glib`, `gnome`, `macosx`, `windows`, `swiftdialog`), local hardware/printing (`blink1`, `cups`, `ipp`), and the local `syslog` socket.
- **Attachments are not supported** by any service.
- `msteams://` maps to Workflows (legacy Office 365 connectors are retired).
- Slack and Rocket.Chat support webhook mode only; Matrix supports rooms, not direct messages.
- Invalid targets (phone numbers, emails, IDs) make the URL fail to parse instead of being silently dropped.
- Plain-HTTP upstream endpoints were upgraded to HTTPS where the provider supports it (e.g. Kavenegar, DAPNET).
- Jira/Opsgenie keep no local state: each alert gets an alias used for follow-up actions.
- FCM OAuth takes the service-account key inline (`?email=&key=` or `?keyjson=`), because the hub cannot read server files. Web Push takes the subscription inline (`?sub=`).
- Cloud metadata IPs are blocked even when private egress is allowed.

### Transport security

- HTTPS only; plain `http` is allowed only for approved private, self-hosted hosts.
- SMTP requires TLS (implicit or STARTTLS); plaintext `mailto://` is upgraded to required STARTTLS.
- Non-HTTP protocols use rustls with webpki roots; certificate verification cannot be disabled.
- Redirects are never followed; response sizes are capped.
- Secrets are masked in redacted URLs and scrubbed from failure reasons.

## Private-network targets and SSRF protection

Every outbound request resolves the host, checks **every** resolved IP, and then connects only to those vetted IPs (no DNS rebinding).

| Address class | Default | With *Allow private targets* |
|---|---|---|
| Public internet | Allowed | Allowed only if the host is the service's fixed API host **or** is listed in *Approved hosts* |
| Loopback, RFC 1918, link-local, CGNAT (`100.64/10`), IPv6 ULA, multicast | **Blocked** | Allowed if listed in *Approved hosts* |
| Cloud metadata (`169.254.169.254`, `fd00:ec2::254`) | **Blocked** | **Always blocked** |

To reach a self-hosted Gotify, ntfy or Home Assistant on `192.168.x.x`:

1. **Settings → Allow private targets**: enable.
2. **Settings → Approved hosts**: one entry per line, up to 100. Accepted forms: `host`, `host:port`, `[v6]:port`, or a bare IPv6 address.

   ```text
   192.168.1.50:8080
   gotify.lan
   ntfy.example.com
   ```

> [!IMPORTANT]
> Once *Allow private targets* is on, the approved-host list becomes an **allow-list for all self-hosted targets**, including public ones on your own domain. Well-known service APIs (e.g. Discord, Telegram) are not affected.

A destination test that fails with `blocked private address` or `not in the approved host list` means the host needs to be approved.

## Email with Resend

1. Create a Resend account, verify your sending domain, and create an API key.
2. In NotifyWizard **Settings**, enter the **Resend API key** and the **webhook signing secret** (both write-only).
3. In Resend, add a webhook endpoint pointing at:

   ```text
   <public url>/webhooks/resend/<workspace_id>
   ```

   The exact URL is shown on the Settings page.
4. **Destinations → New → Resend**: set *From*, one or more *To* addresses, and optionally *Reply-To*.

Behaviour:

- Messages are sent as HTML + text with `Idempotency-Key` = delivery ID, so retries never produce duplicates.
- Delivery, bounce and complaint statuses arrive through the webhook, are verified with their **Svix signature** (5-minute tolerance) and de-duplicated.
- Errors are classified as *rejected* (no retry), *transient* (retry, honours `Retry-After`) or *unknown* (retry with the same idempotency key).

> [!NOTE]
> The Resend webhook endpoint must be reachable from the internet for status updates. Sending works without it.

## Destination options

| Option | Effect |
|---|---|
| Enabled | Disabled destinations are skipped by rules |
| Allow sensitive content | Show titles/fields of events marked sensitive (e.g. Whisparr) instead of `[redacted]` |
| Allow remote images | Permit `https` `<img>` sources (e.g. posters) in HTML email |

## Delivery lifecycle

| Status | Meaning |
|---|---|
| `pending` | Queued in the outbox |
| `sending` | In progress |
| `accepted` | The service accepted the message |
| `delivered` | Confirmed delivered (Resend webhooks) |
| `failed` | Attempt failed; will retry |
| `dead` | Gave up after 8 attempts |
| `unknown` | Ambiguous outcome; **not** retried automatically to avoid duplicates |

Retries use exponential backoff: 30 s × 2ⁿ, capped at 1 hour, up to 8 attempts. `failed`, `dead` and `unknown` deliveries can be replayed by an operator from **Deliveries**. Each workspace also has an hourly send quota (default 500); deliveries over quota are deferred, not dropped.
