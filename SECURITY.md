# Security Policy

Please **do not** report security vulnerabilities in public GitHub issues.

Email **security@dynacop.com** with details. We aim to acknowledge reports within
2 business days. See <https://dynacop.com/security> and our security.txt at
<https://dynacop.com/.well-known/security.txt>.

## Handling API keys in these examples

- Pass your `dyn_live_` key via the `DYNACOP_API_KEY` environment variable — never
  hard-code it and never commit it. See [`examples/.env.example`](examples/.env.example).
- Send the key only in the `Authorization` header, never in a URL.
- The shell examples pass the key through a `0600` curl config file so it does not appear
  in the process list (`ps`).
- Prefer **workspace-scoped** keys. A **provider-scoped** key can read exported attack
  data across all of your managed customer workspaces — store it only on a centrally
  managed integration host.
- Rotate by creating a new key, switching consumers, then revoking the old one. Revoke
  immediately if a key may have been exposed.
