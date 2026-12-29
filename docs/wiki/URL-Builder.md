# URL Builder

*New in v0.2.0.* Apprise URLs are compact but hard to type by hand. The **URL builder** (`/url-builder`, also linked from the dashboard and **Destinations**) builds a valid URL for any service supported by `apprise-rs`, and can turn it into a destination with one click.

![URL builder service picker with popular services, search and the full service list](images/06-url-builder.png)

## Picking a service

The page lists **Popular** services first: Discord, Telegram, ntfy, Gotify, Pushover, Slack, email, Matrix, Teams, Pushbullet, Signal, JSON, Apprise API, MQTT, Rocket.Chat, Mattermost, Zulip, LINE, Twilio, AWS SNS/SES, SendGrid and Resend. **All other services** follow, with a search box. Each service has its own page at `/url-builder/<service id>`, with a link to the Apprise documentation and badges for HTML/Markdown support.

## Building a URL

![Discord URL builder form with webhook id and token fields and the generated, redacted URL](images/07-url-builder-discord.png)

- **Fields** come from the service's URL template (e.g. `discord://{webhook_id}/{webhook_token}`). Tokens, passwords and keys use password inputs. They are never sent back into the form, so you have to type them again if validation fails.
- **Scheme**: services with several schemes (e.g. `mailto://` / `mailtos://`) let you pick one.
- **Message format**: `text`, `markdown` or `html` (blank = service default).
- **Long messages**: `upstream`, `truncate` or `split` (blank = service default).
- **Extra query parameters**: one `key=value` per line, for the service-specific options described in the Apprise documentation.

**Build URL** shows:

- the URL with its secrets **redacted**;
- **Connects to**: the hosts the URL will contact, so you can check where your notifications go;
- **Reveal the full URL (contains secrets)**: a collapsed box to copy from. The page is never cached.
- **Create destination from this URL** (Operator role and above) creates an Apprise destination at `/destinations` with the name you enter.

## Editing an existing URL

Paste an existing URL into **Paste an existing URL to edit** and press **Fill fields from URL**. The builder splits it into the form fields so you can change one value and rebuild. The pasted URL is only used to fill the form. It is not stored.

See [Destinations](Destinations) for testing and managing the destination afterwards.
