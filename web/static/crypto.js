// All encryption happens here, in the browser. The server only ever receives
// ciphertext and hashes; the key lives in the part of the link after "#",
// which browsers do not send.

const PBKDF2_ITERATIONS = 600_000;
const PAD_BLOCK = 256; // hides the exact length of short secrets

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export const toBase64Url = (bytes) =>
  toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

export const fromBase64Url = (text) => fromBase64(text.replaceAll("-", "+").replaceAll("_", "/"));

export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

async function hkdf(material, salt, info) {
  const key = await crypto.subtle.importKey("raw", material, "HKDF", false, ["deriveBits"]);
  const params = { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode(info) };
  return new Uint8Array(await crypto.subtle.deriveBits(params, key, 256));
}

// Proves that the caller holds the link. Knowing the id alone is not enough to
// look at, open or delete a secret.
export const linkToken = (linkKey) => hkdf(linkKey, new Uint8Array(0), "password-share link v1");

export async function deriveKeys(linkKey, salt, passphrase) {
  let material = linkKey;
  if (passphrase) {
    const base = await crypto.subtle.importKey(
      "raw", encoder.encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
    const params = { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS };
    const stretched = new Uint8Array(await crypto.subtle.deriveBits(params, base, 256));
    material = new Uint8Array([...linkKey, ...stretched]);
  }
  const rawKey = await hkdf(material, salt, "password-share encrypt v1");
  return {
    encryptionKey: await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt", "decrypt"]),
    accessToken: await hkdf(material, salt, "password-share access v1"),
  };
}

// ISO/IEC 7816-4 padding: a 0x80 marker, then zeros up to the block size.
function pad(bytes) {
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / PAD_BLOCK) * PAD_BLOCK);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  return padded;
}

function unpad(bytes) {
  let end = bytes.length - 1;
  while (end >= 0 && bytes[end] === 0) end--;
  if (bytes[end] !== 0x80) throw new Error("bad padding");
  return bytes.subarray(0, end);
}

export async function encrypt(key, text) {
  const iv = randomBytes(12);
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pad(encoder.encode(text)));
  return { iv, ciphertext: new Uint8Array(sealed) };
}

export async function decrypt(key, iv, ciphertext) {
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return decoder.decode(unpad(new Uint8Array(opened)));
}
