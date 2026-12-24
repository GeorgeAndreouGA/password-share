import * as vault from "./crypto.js";
import { $, api, base, copy, formatDate, show, toggleVisibility } from "./common.js";

const form = $("create-form");
const secret = $("secret");
const passphrase = $("passphrase");
const submit = $("submit");
const error = $("create-error");

let created; // { id, token } of the link just made, so it can be deleted

const fail = (message) => {
  error.textContent = message;
  error.hidden = false;
};

const messages = {
  full: "The server is holding as many secrets as it can. Try again later.",
  rate_limited: "You have created several links in a short time. Wait a minute, then try again.",
  too_large: "That secret is too large. Shorten it and try again.",
  sign_in: "You need to sign in to create links. Reload the page and try again.",
};

const count = () => {
  $("count").textContent = `${secret.value.length.toLocaleString("en-GB")} of 10,000 characters`;
};
secret.addEventListener("input", count);
toggleVisibility($("toggle-passphrase"), passphrase);

if (!window.isSecureContext) {
  fail("Encryption needs a secure connection. Open this page over https.");
  submit.disabled = true;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  if (!secret.value) {
    fail("Enter the secret you want to share.");
    secret.focus();
    return;
  }
  submit.disabled = true;
  submit.textContent = "Encrypting…";
  try {
    const linkKey = vault.randomBytes(32);
    const salt = vault.randomBytes(16);
    const { encryptionKey, accessToken } = await vault.deriveKeys(linkKey, salt, passphrase.value);
    const { iv, ciphertext } = await vault.encrypt(encryptionKey, secret.value);
    const token = await vault.linkToken(linkKey);

    const result = await api("/api/secrets", {
      ciphertext: vault.toBase64(ciphertext),
      iv: vault.toBase64(iv),
      salt: vault.toBase64(salt),
      linkHash: vault.toBase64(await vault.sha256(token)),
      accessHash: vault.toBase64(await vault.sha256(accessToken)),
      passphrase: passphrase.value !== "",
      ttl: Number(form.querySelector('input[name="ttl"]:checked').value),
    });

    created = { id: result.id, token: vault.toBase64(token) };
    $("link").value = `${location.origin}${base}/s/${result.id}#${vault.toBase64Url(linkKey)}`;
    $("expires").textContent = formatDate(result.expiresAt);
    $("passphrase-note").hidden = passphrase.value === "";
    secret.value = "";
    passphrase.value = "";
    count();
    show("view-ready");
  } catch (err) {
    fail(messages[err.message] ?? "The link could not be created. Check your connection and try again.");
  } finally {
    submit.disabled = false;
    submit.textContent = "Create link";
  }
});

$("copy").addEventListener("click", () => copy($("link").value, $("copy")));
$("link").addEventListener("focus", () => $("link").select());

$("destroy").addEventListener("click", async () => {
  const status = $("ready-error");
  status.hidden = true;
  try {
    await api(`/api/secrets/${created.id}/destroy`, { linkToken: created.token });
  } catch (err) {
    if (err.status !== 404) {
      status.textContent = "The link could not be deleted. Try again.";
      status.hidden = false;
      return;
    }
  }
  $("link").value = "";
  show("view-deleted");
});

for (const button of document.querySelectorAll("[data-restart]")) {
  button.addEventListener("click", () => {
    $("link").value = "";
    created = undefined;
    show("view-form");
    secret.focus();
  });
}
