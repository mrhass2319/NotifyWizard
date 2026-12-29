# Health Notifications

*New in v0.3.0.* NotifyWizard can tell you when part of your setup breaks and when it recovers: a connector goes offline, an app stops answering, a destination keeps failing, or the Resend account has a problem. Each problem is announced **once** and each recovery **once**, after repeated failures. A single failed check doesn't trigger a notification.

## Turning it on

1. **Settings → Health notifications**, tick **Send health notifications** (admin role).
2. Under **Notify about**, choose the categories (see below). The defaults are *Connector offline* and *Source unreachable*.
3. Under **Send to**, choose one or more destinations.
4. **Save health notifications**.

This creates and manages a rule named **"Health notifications"** (order `-100`). It selects the event kinds `health_issue`, `health_restored` and `application_update`, and has a `health_category` field filter with your categories. Turning the setting off disables the rule. Edit the setting, not the rule: saving the setting overwrites the rule's kinds, destinations and category filter.

## Categories

| Category (`health_category`) | Issue | Recovery | When |
|---|---|---|---|
| `connector_offline` | Connector *offline* | Connector *back online* | No heartbeat for **5 minutes** (connectors report every 60 s; the hub checks every minute). Recovery when it reports again |
| `source_unreachable` | Source *unreachable* | *Reachable again* | **2 failed polls** in a row (network error, timeout, 5xx…); recovery on the next successful poll |
| `source_auth` | *Authentication failed* (401) or *access denied* (403) | *Access restored* | **2 failed polls** in a row; recovery on the next successful poll |
| `app_health` | App health *warning* or *error* (the app's own health checks, low disk space, stalled queue items, overdue tasks…, see [Health checks](Connecting-Apps#health-checks)) | *Health restored* | Present on **2 consecutive** health checks; cleared after being absent on 2 checks. A warning that escalates to an error is announced again |
| `app_update` | *Update available* | | Once per version text |
| `destination_failing` | Destination *failing* | Destination *recovered* | **3 consecutive** failed delivery attempts; recovery on the next success |
| `resend_account` | Resend account *warning* / *error* (domains, webhook, API key, bounce or complaint rate, see [Resend](Resend#account-health)) | *Healthy again* | Checked every **10 minutes**; announced after **2** failing checks, and again when the set of problems changes. Recovery on the first clean check |

Connector heartbeats, destinations and the Resend account are tracked by the hub. Source and app health transitions are tracked by the connector, which persists its state, so restarts don't send the alerts again. App health needs polling enabled on the source. Connectors older than v0.3.0 don't send source or app transitions.

## Event fields

Health events have the kinds `health_issue`, `health_restored` or `application_update` and these fields:

| Field | Meaning |
|---|---|
| `app` | The app (e.g. `Sonarr`), or `NotifyWizard connector`, `Destination`, `Resend` |
| `source_name` | Name of the source, connector or destination |
| `status` | e.g. `offline`, `online`, `unreachable`, `auth_failed`, `access_denied`, `warning`, `error`, `failing`, `update_available`, `ok` |
| `health_category` | One of the categories above |
| `reason` | Why: redacted (words containing URLs or `@` become `[redacted]`) and capped in length |
| `since` | Start of the problem (RFC 3339) |
| `downtime_minutes` | Recovery events only |
| `previous_status`, `level`, `failures` | Where applicable |

The built-in templates show *Source*, *Status*, *Reason*, *Since* and *Downtime (minutes)*. Custom templates can use `{{ event.fields.reason }}` and the other fields; see [Rules and Templates](Rules-and-Templates#variables).

## Using your own rules

Health events are **opt-in**. A catch-all rule (no event kinds selected) does **not** receive them, so existing rules don't start sending status messages after an upgrade. To route them yourself:

- select the event kinds *Health Issue*, *Health Restored* and/or *Application Update*, and
- optionally add a **Field filter** on *Health category* (see [Field filters](Rules-and-Templates#field-filters)).

**Test rule** explains why a catch-all rule doesn't match a status event.

> [!TIP]
> Send health notifications to a destination that does not depend on what is being monitored. For example, if Resend may fail, don't use Resend as the only health destination.
