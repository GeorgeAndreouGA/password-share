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

The layout follows Bitwarden Send, chosen from mockups of several sharing products. It uses the product's own name and icons, not Bitwarden's.

- Sender: an app shell with a navy sidebar, grouped cards and an action bar pinned to the bottom. On phones the sidebar becomes a top bar and the action bar follows the form.
- Recipient: a single centred card with one action.
- Colour: navy `#162455`, action blue `#175ddc`, red only for destructive actions and errors. Light only.
- Type: Inter, with IBM Plex Mono for secrets and links. Both are self-hosted.
