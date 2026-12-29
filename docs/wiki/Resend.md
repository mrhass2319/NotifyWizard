# Resend

NotifyWizard sends email through [Resend](https://resend.com). Since **v0.3.0** it also reads your Resend account. This fills the pickers in destination and newsletter forms, shows an account overview, registers the status webhook for you, and checks the account's health.

## Setup

1. Create a Resend account, verify your sending domain, and create an API key (see [API key permissions](#api-key-permissions)).
2. In NotifyWizard **Settings**, enter the **Resend API key**. It is stored encrypted and never shown again.
3. Open **Destinations → Resend account overview** (`/resend`) and click **Register webhook**. NotifyWizard creates a Resend webhook for

   ```text
   <public url>/webhooks/resend/<workspace_id>
   ```

   and stores its signing secret encrypted. If a webhook for this URL already exists, NotifyWizard adopts it and stores its secret. Registering needs an **admin**, a **full-access** key, and an `https` public URL (`NOTIFYWIZARD_PUBLIC_URL`), because Resend only delivers webhooks to `https`.

   **Without a full-access key:** in Resend → Webhooks, add the endpoint above with the events *delivered*, *bounced*, *failed*, *complained*, *suppressed* and *delivery delayed*, then paste its signing secret into **Settings**.
4. **Destinations → Add email (Resend)**. See [Destination form](#destination-form).

> [!NOTE]
> The webhook endpoint must be reachable from the internet for delivery statuses to update. Sending works without it.

## API key permissions

| Key | What works |
|---|---|
| **Full access** | Everything: pickers for senders, segments and topics; the `/resend` overview; **Register webhook**; segment delivery; account health checks |
| **Sending access** (restricted) | Sending to manual recipients and recipient lists. Senders, segments and topics are entered by hand (the form explains why). Segment *destinations* fail, because they need to list contacts |

NotifyWizard detects a sending-only key from Resend's `restricted_api_key` error. It shows a notice instead of an error unless a destination needs a segment.

## Account overview (`/resend`)

Operators can open **Destinations → Resend account overview**. The page shows:

- **Health:** the checks listed in [Account health](#account-health).
- **Webhook:** the endpoint for this hub, whether a signing secret is stored, and **Register webhook** (or **Store signing secret** when the webhook exists).
- **Last 7 days:** Resend's email totals and rates (sent, delivered, bounce rate…).
- **Domains** (status, region, sending/receiving), **Inboxes**, **Topics**, and **Segments** with contact and subscriber counts (when Resend's metrics API returns them).
- **Recent emails** and **Recent broadcasts** (10 each), and the number of suppressed addresses.

Data is cached for about a minute. **Refresh** reloads it. Listings are capped at 20 pages and 1000 items, and each refresh has a 20-second budget. A section that cannot be loaded is hidden, and the rest of the page still works.

## Destination form

| Field | Choices |
|---|---|
| **From** | A Resend **inbox**, or a **local part** plus a **verified domain** (with an optional display name), or a free-form address. The domain must be verified in Resend |
| **Recipients** | **Manual:** up to 50 addresses, in one email (recipients see each other). **Recipient list:** a [recipient list](#recipient-lists). **Resend segment:** a segment, optionally limited to a **topic** |
| **Reply-to** | An inbox, or any address (optional) |

With a sending-only key, or when the account cannot be read, the pickers fall back to plain text fields, and you can always type a segment or topic id. The destinations list summarizes recipients, for example `List "Family" (4 recipients)`.

### List and segment delivery

For a recipient list or a segment, NotifyWizard sends **one private email per recipient** through `POST /emails/batch`, 100 per call:

- Addresses are normalized, de-duplicated and sorted, so batches stay stable across retries.
- For segments, only **subscribed** contacts are used, and addresses on Resend's **suppression** list are dropped. With a topic, Resend skips contacts who opted out of it. Contacts are cached for 5 minutes.
- At most **1000** recipients. Above that, the delivery is rejected; use a [newsletter](Newsletters) broadcast for large segments.
- Each chunk has its own idempotency key, `<delivery id>-b<n>-<hash of its recipients>`. A retry replays chunks that were already accepted, and a changed recipient set never reuses a key. A **409** idempotency conflict is retried after 30 s and never assumed delivered.
- Webhook statuses of every per-recipient email are mapped back to the delivery.

## Recipient lists

**Destinations → Recipient lists** (`/recipient-lists`; editing needs the operator role) holds named address lists:

- addresses separated by new lines, commas or semicolons, from 1 to **1000** per list;
- an invalid address is reported and the list is not saved; duplicates are removed;
- stored encrypted like other records;
- the list page shows which destinations use each list. A list in use can't be deleted until those destinations are changed.

## Newsletter broadcasts

In a [newsletter](Newsletters), **Resend segment broadcast** chooses the sending destination, a **segment** and an optional **topic** from dropdowns (or ids typed by hand). Resend sends one broadcast to every subscribed contact of the segment, with their unsubscribe link. With a topic, only contacts subscribed to it receive it. Newsletters saved before v0.3.0 with an `audience_id` keep working.

## Delivery behaviour

- Messages are sent as HTML and text, with `Idempotency-Key` = delivery ID, so retries never produce duplicates.
- Delivery, bounce and complaint statuses arrive through the webhook. They are verified with their **Svix signature** (5-minute tolerance) and de-duplicated.
- Errors are classified as *rejected* (no retry), *transient* (retry, honours `Retry-After`) or *unknown* (retry with the same idempotency key).

## Account health

These checks appear on `/resend` and the Destinations page. With [health notifications](Health-Notifications) enabled, they are also sent as the *Resend account* category: checked every 10 minutes and announced after 2 failing checks in a row.

| Level | Check |
|---|---|
| Error | Email destinations exist but no API key is set |
| Error / notice | Sending-only key: an error if a destination emails a segment, otherwise a notice |
| Error / warning | The API rejected the key (error), or was unreachable or rate limited (warning) |
| Error | No verified sending domain |
| Warning | A domain is not verified, or a destination sends from an unverified domain |
| Warning | No webhook points to this hub, the hub's webhook is disabled, or its signing secret is not stored |
| Warning | Bounce rate ≥ 4 % or spam complaint rate ≥ 0.08 % over 7 days (from 20 sent emails) |
