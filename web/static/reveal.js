import * as vault from "./crypto.js";
import { $, api, copy, formatTime, show, toggleVisibility } from "./common.js";

const id = location.pathname.split("/").pop();
const passphrase = $("passphrase");
const button = $("reveal");
const label = button.querySelector("span"); // the button also holds an icon
const error = $("reveal-error");

let linkKey;
let details; // { salt, passphrase, expiresAt }

const fail = (message) => {
  error.textContent = message;
  error.hidden = false;
};

function readKey() {
  try {
    const key = vault.fromBase64Url(location.hash.slice(1));
    return key.length === 32 ? key : null;
  } catch {
    return null;
  }
}

async function open() {
  linkKey = readKey();
  if (!window.isSecureContext) return show("view-insecure");
  if (!linkKey) return show("view-incomplete");
  try {
    const token = vault.toBase64(await vault.linkToken(linkKey));
    details = await api(`/api/secrets/${id}/peek`, { linkToken: token });
  } catch (err) {
    if (err.status === 404) return show("view-gone");
    return show(err.status === 429 ? "view-busy" : "view-unreachable");
  }
  $("expires").textContent = formatTime(details.expiresAt);
  $("passphrase-field").hidden = !details.passphrase;
  show("view-sealed");
}

$("reveal-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  error.hidden = true;
  if (details.passphrase && !passphrase.value) {
    fail("Enter the passphrase the sender gave you.");
    passphrase.focus();
    return;
  }
  button.disabled = true;
  label.textContent = "Opening…";
  try {
    const salt = vault.fromBase64(details.salt);
    const { encryptionKey, accessToken } = await vault.deriveKeys(linkKey, salt, passphrase.value);
    const sealed = await api(`/api/secrets/${id}/reveal`, {
      linkToken: vault.toBase64(await vault.linkToken(linkKey)),
      accessToken: vault.toBase64(accessToken),
    });
    $("plaintext").textContent = await vault.decrypt(
      encryptionKey, vault.fromBase64(sealed.iv), vault.fromBase64(sealed.ciphertext));
    passphrase.value = "";
    history.replaceState(null, "", location.pathname); // keep the key out of history
    show("view-opened");
  } catch (err) {
    if (err.message === "wrong_passphrase") {
      const left = err.data.attemptsLeft;
      if (left === 0) return show("view-locked");
      fail(`That passphrase is not right. ${left} ${left === 1 ? "try" : "tries"} left.`);
      passphrase.select();
    } else if (err.status === 404) {
      show("view-gone");
    } else if (err.message === "rate_limited") {
      fail("Too many requests. Wait a minute, then try again.");
    } else {
      fail("The secret could not be opened. Check your connection and try again.");
    }
  } finally {
    button.disabled = false;
    label.textContent = "Reveal secret";
  }
});

$("copy").addEventListener("click", () => copy($("plaintext").textContent, $("copy")));
for (const retry of document.querySelectorAll("[data-retry]")) {
  retry.addEventListener("click", () => location.reload());
}
toggleVisibility($("toggle-passphrase"), passphrase);
window.addEventListener("hashchange", () => location.reload());

open();
