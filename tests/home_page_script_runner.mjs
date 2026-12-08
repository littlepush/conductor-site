import { readFile } from "node:fs/promises";
import vm from "node:vm";

class TestElement {
  constructor(tagName, id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.attributes = new Map();
    this.children = [];
    this.className = "";
    this.href = "";
    this.listeners = new Map();
    this.textContent = "";
    this.type = "";
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  replaceChildren(...children) {
    this.children = children;
    this.textContent = "";
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(name, listener) {
    this.listeners.set(name, listener);
  }

  click() {
    const listener = this.listeners.get("click");
    if (listener) listener({ target: this });
  }

  get innerText() {
    const parts = [];
    if (this.textContent) parts.push(this.textContent);
    for (const child of this.children) {
      if (child.innerText) parts.push(child.innerText);
    }
    return parts.join("\n");
  }
}

function makeResponse(status, body) {
  return {
    status,
    headers: new Headers(),
    text: async () => JSON.stringify(body),
  };
}

function snapshot(accountState) {
  return {
    text: accountState.innerText,
    busy: accountState.getAttribute("aria-busy"),
    links: accountState.children
      .filter((child) => child.tagName === "A")
      .map((link) => ({ text: link.textContent, href: link.href })),
    buttons: accountState.children
      .filter((child) => child.tagName === "BUTTON")
      .map((button) => button.textContent),
  };
}

async function waitUntilFinished(accountState) {
  const deadline = Date.now() + 5000;
  while (accountState.getAttribute("aria-busy") !== "false") {
    if (Date.now() >= deadline) throw new Error("homepage account request did not finish");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function controlledFetch(mode) {
  if (mode === "idempotency") return async () => makeResponse(500, {});
  if (mode === "pending") return () => new Promise(() => {});
  if (mode === "unauthorized") {
    return async () => makeResponse(401, {
      error: { code: "unauthorized", message: "authentication required" },
    });
  }
  if (mode === "server-error") {
    return async () => makeResponse(503, {
      error: { code: "unavailable", message: "try again" },
    });
  }
  if (mode === "network-error") return async () => Promise.reject(new Error("offline"));
  if (mode === "retry") {
    const responses = [
      makeResponse(503, { error: { code: "unavailable", message: "try again" } }),
      makeResponse(200, { user: { id: "user-1", email: "recovered@example.com" } }),
    ];
    return async () => responses.shift();
  }
  throw new Error(`unknown controlled mode: ${mode}`);
}

function realFetch(baseUrl, cookie) {
  return (path, options = {}) => {
    const headers = new Headers(options.headers || {});
    headers.set("Cookie", `conductor_session=${cookie}`);
    return fetch(new URL(path, baseUrl), { ...options, headers });
  };
}

async function run() {
  const [scriptPath, mode, baseUrl, cookie] = process.argv.slice(2);
  if (!scriptPath || !mode) throw new Error("script path and mode are required");

  const accountState = new TestElement("div", "home-account-state");
  accountState.setAttribute("aria-busy", "true");
  const documentListeners = new Map();
  const document = {
    body: { dataset: { page: "home" } },
    addEventListener: (name, listener) => documentListeners.set(name, listener),
    createElement: (tagName) => new TestElement(tagName),
    getElementById: (id) => (id === "home-account-state" ? accountState : null),
  };
  const fetchImplementation =
    mode === "real" ? realFetch(baseUrl, cookie) : controlledFetch(mode);
  const context = {
    URL,
    URLSearchParams,
    Headers,
    Element: TestElement,
    HTMLElement: TestElement,
    clearInterval,
    console,
    crypto: {
      randomUUID: (() => {
        let value = 0;
        return () => `request-key-${++value}`;
      })(),
    },
    document,
    fetch: fetchImplementation,
    setInterval,
    window: { location: { pathname: "/", search: "" } },
  };

  const source = await readFile(scriptPath, "utf8");
  vm.runInNewContext(source, context, { filename: scriptPath });
  if (mode === "idempotency") {
    const state = { fingerprint: null, key: null };
    const first = context.requestKeyFor(state, { text: "same" });
    const retry = context.requestKeyFor(state, { text: "same" });
    const changed = context.requestKeyFor(state, { text: "changed" });
    context.clearRequestKey(state);
    const afterSuccess = context.requestKeyFor(state, { text: "changed" });
    return { first, retry, changed, afterSuccess };
  }
  const domContentLoaded = documentListeners.get("DOMContentLoaded");
  if (!domContentLoaded) throw new Error("site.js did not register DOMContentLoaded");
  domContentLoaded();

  if (mode === "pending") return snapshot(accountState);
  await waitUntilFinished(accountState);
  if (mode !== "retry") return snapshot(accountState);

  const before = snapshot(accountState);
  const retry = accountState.children.find((child) => child.tagName === "BUTTON");
  if (!retry) throw new Error("retry button was not rendered");
  retry.click();
  await waitUntilFinished(accountState);
  return { before, after: snapshot(accountState) };
}

try {
  process.stdout.write(`${JSON.stringify(await run())}\n`);
} catch (error) {
  console.error(error);
  process.exitCode = 1;
}
