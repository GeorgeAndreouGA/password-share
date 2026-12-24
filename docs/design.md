# Design

## Goal

Let someone hand a password to one other person without leaving it in chat or email history. Self-hosted, hardened for production, servable from a subpath, with a plain professional interface.

## Approaches considered

| Choice | Picked | Rejected, and why |
|---|---|---|
| Where to encrypt | In the browser, key in the URL fragment | On the server: simpler, but the server and its logs would see passwords |
| Server | Go, standard library only, `scratch` image | Node or Python: larger images and dependencies to keep patched |
| Storage | One file per secret on a volume | Redis: a second service to secure. Memory only: every deploy would break unread links |

## Protocol

`K` is 32 random bytes placed after `#` in the link. `salt` is 16 random bytes stored with the secret.

```
linkToken   = HKDF(K, "link")
material    = K, or K || PBKDF2-SHA256(passphrase, salt, 600000)
encryptKey  = HKDF(material, salt, "encrypt")
accessToken = HKDF(material, salt, "access")
```

The server stores ciphertext, IV, salt, `SHA-256(linkToken)`, `SHA-256(accessToken)`, the expiry and an attempt counter.

- Every request about a secret needs `linkToken`. An id found in a log is useless: it cannot reveal, delete or burn attempts.
- Revealing needs `accessToken`, so wrong passphrases are counted by the server. It cannot guess the passphrase offline because it never has `K`.
- The file is removed before the ciphertext is returned, and only the caller whose removal succeeds gets it.
- Plaintext is padded to 256-byte blocks before encryption to hide its length.

## Interface

The visual idea is the security tint printed inside envelopes so the contents cannot be read through the paper. It marks whatever is sealed and nothing else.

- Colour: ink blue `#1e3d94`, paper `#f5f6f8`, ink `#151922`, red only for destructive actions and errors. Light and dark follow the system.
- Type: Atkinson Hyperlegible Next, with its Mono cut for secrets.
- Layout: left-aligned form with a short three-step explanation beside it. The recipient page is a single centred column with one action.
