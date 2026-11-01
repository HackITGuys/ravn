# Provider fixtures

Responses used by the provider tests (`tests/providers/`). Tests never call live APIs.

- Every fixture here is **synthesised from the provider's API documentation**, not recorded,
  and uses documentation values only: IPs from 192.0.2.0/24, 198.51.100.0/24 and
  203.0.113.0/24; `example.*` domains; obviously fake hashes. Public CVE data is used as-is.
- When you replace one with a recorded response, sanitise it first: remove keys, account
  IDs, emails and personal data; swap real indicators for documentation values; trim unused
  fields; and update the `_comment` field (where the format allows one) with source and date.
