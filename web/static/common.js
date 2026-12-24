export const base = document.documentElement.dataset.base;

export const $ = (id) => document.getElementById(id);

// A reverse proxy answers these itself, without our JSON body.
const proxyErrors = { 401: "sign_in", 413: "too_large", 429: "rate_limited" };

export async function api(path, body) {
  const response = await fetch(base + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    redirect: "error",
  });
  if (response.status === 204) return {};
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const code = data.error ?? proxyErrors[response.status] ?? "internal";
    throw Object.assign(new Error(code), { status: response.status, data });
  }
  return data;
}

// A link lasts an hour, so the time of day is enough.
export const formatTime = (value) =>
  new Date(value).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

// Shows one of the page's sections and moves focus to its heading so screen
// readers announce the change.
export function show(id) {
  for (const view of document.querySelectorAll("[data-view]")) view.hidden = view.id !== id;
  $(id).querySelector("h1")?.focus();
}

export async function copy(text, button) {
  const label = button.textContent;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Select and copy it manually";
  }
  setTimeout(() => (button.textContent = label), 2500);
}

export function toggleVisibility(button, input) {
  button.addEventListener("click", () => {
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    button.textContent = reveal ? "Hide" : "Show";
    button.setAttribute("aria-pressed", String(reveal));
  });
}
