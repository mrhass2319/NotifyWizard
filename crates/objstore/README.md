# objstore

Encrypted, versioned local object store used as the NotifyWizard database.

- AES-256-GCM envelope encryption (per-object DEK wrapped by a master key).
- HMAC-hashed file/dir names; names key stored wrapped in `store.meta`.
- Atomic writes, compare-and-swap (`put_if`), `update`, process lock (`LOCK`).
- Keys: `NOTIFYWIZARD_MASTER_KEYS=kid:base64,...` (primary first) or
  `NOTIFYWIZARD_MASTER_KEYS_FILE` (mode 0600). Rotate by prepending a new key,
  calling `Store::rotate`, then removing the old key.
