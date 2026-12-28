# resend-client

Minimal Resend client: `send` (validated, idempotent), `get_email`, and
Svix webhook verification (`verify_webhook`). Errors are classified as
`Rejected` (don't retry), `Transient` (retry, honours `Retry-After`) or
`Unknown` (sent but no answer; retry with the same idempotency key).
The API key is never logged or included in errors.
