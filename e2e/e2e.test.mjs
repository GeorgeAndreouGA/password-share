// Drives a running instance in a real browser, because encryption, the link
// format and the page states only exist there.
//
//   BASE_URL=http://127.0.0.1:8080/ npm test
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { chromium } from "playwright";

const BASE_URL = (process.env.BASE_URL ?? "http://127.0.0.1:8080/").replace(/\/?$/, "/");

let browser;
const problems = []; // console errors, CSP violations and page errors
const sent = []; // every request the browser made

before(async () => {
  browser = await chromium.launch();
});
after(async () => {
  await browser.close();
});

async function newPage() {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  page.on("pageerror", (err) => problems.push(err.message));
  page.on("console", (msg) => {
    // Refused API calls (wrong passphrase, used link) are expected statuses.
    if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) problems.push(msg.text());
  });
  page.on("request", (req) => sent.push(`${req.url()} ${JSON.stringify(req.headers())} ${req.postData() ?? ""}`));
  return page;
}

const heading = (page, name) => page.getByRole("heading", { level: 1, name }).waitFor();

async function createLink(secret, passphrase = "") {
  const page = await newPage();
  await page.goto(BASE_URL);
  await page.getByLabel("Secret", { exact: true }).fill(secret);
  if (passphrase) await page.locator("#passphrase").fill(passphrase);
  await page.getByRole("button", { name: "Create link" }).click();
  await heading(page, "Your link is ready");
  return { page, link: await page.locator("#link").inputValue() };
}

async function visit(link) {
  const page = await newPage();
  await page.goto(link);
  return page;
}

const reveal = (page) => page.getByRole("button", { name: "Reveal secret" }).click();

test("a secret can be read exactly once", async () => {
  const secret = "correct-horse-battery\n  indented line, ünïcode ✓ <script>alert(1)</script>";
  const { link } = await createLink(secret);

  assert.ok(link.startsWith(BASE_URL + "s/"), `link ${link} should be under ${BASE_URL}`);
  const key = new URL(link).hash.slice(1);
  assert.match(key, /^[A-Za-z0-9_-]{43}$/);

  // A preview bot or an accidental visit must not consume it.
  await heading(await visit(link), "You have been sent a secret");

  const recipient = await visit(link);
  await reveal(recipient);
  await heading(recipient, "Your secret");
  assert.equal(await recipient.locator("#plaintext").textContent(), secret);
  assert.equal(new URL(recipient.url()).hash, "", "key should be removed from the address bar");

  await heading(await visit(link), "This link no longer works");

  const traffic = sent.join("\n");
  assert.ok(!traffic.includes("correct-horse-battery"), "plaintext left the browser");
  assert.ok(!traffic.includes(key), "decryption key left the browser");
});

test("a passphrase is required when one was set", async () => {
  const { link } = await createLink("with passphrase", "open sesame");
  const page = await visit(link);
  await page.locator("#passphrase").fill("wrong");
  await reveal(page);
  await page.getByText("4 tries left").waitFor();

  await page.locator("#passphrase").fill("open sesame");
  await reveal(page);
  await heading(page, "Your secret");
  assert.equal(await page.locator("#plaintext").textContent(), "with passphrase");
  assert.ok(!sent.join("\n").includes("open sesame"), "passphrase left the browser");
});

test("five wrong passphrases destroy the secret", async () => {
  const { link } = await createLink("guess me", "right one");
  const page = await visit(link);
  await page.locator("#passphrase").fill("nope");
  for (let left = 4; left > 0; left--) {
    await reveal(page);
    await page.getByText(new RegExp(`${left} (try|tries) left`)).waitFor();
  }
  await reveal(page);
  await heading(page, "The secret has been deleted");
  await heading(await visit(link), "This link no longer works");
});

test("the sender can delete an unread link", async () => {
  const { page, link } = await createLink("sent to the wrong person");
  await page.getByRole("button", { name: "Delete this link" }).click();
  await heading(page, "Link deleted");
  await heading(await visit(link), "This link no longer works");
});

test("a link without its key is explained and leaves the secret intact", async () => {
  const { link } = await createLink("still here");
  await heading(await visit(link.split("#")[0]), "Part of the link is missing");

  const page = await visit(link);
  await reveal(page);
  await heading(page, "Your secret");
});

test("no script errors or content security policy violations", () => {
  assert.deepEqual(problems, []);
});
