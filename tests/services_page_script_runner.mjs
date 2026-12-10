import { readFile } from "node:fs/promises";
import vm from "node:vm";

class TestElement {
  constructor(document, tagName, id = "") {
    this.document = document;
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.attributes = new Map();
    this.children = [];
    this.className = "";
    this.dataset = {};
    this.disabled = false;
    this.hidden = false;
    this.checked = false;
    this.name = "";
    this.parentElement = null;
    this.required = false;
    this.selected = false;
    this.textContent = "";
    this.type = "";
    this.value = "";
    this.listeners = new Map();
  }

  appendChild(child) {
    child.parentElement = this;
    this.children.push(child);
    if (this.tagName === "SELECT" && child.tagName === "OPTION") {
      if (this.value === "" || child.selected) this.value = child.value;
    }
    return child;
  }

  append(...children) {
    for (const child of children) this.appendChild(child);
  }

  replaceChildren(...children) {
    this.children = [];
    this.textContent = "";
    if (this.tagName === "SELECT") this.value = "";
    this.append(...children);
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(name, listener) {
    const listeners = this.listeners.get(name) || [];
    listeners.push(listener);
    this.listeners.set(name, listeners);
  }

  async trigger(name, event = {}) {
    const supplied = {
      preventDefault() {},
      target: this,
      ...event,
    };
    for (const listener of this.listeners.get(name) || []) await listener(supplied);
  }

  async click() {
    await this.trigger("click");
  }

  focus() {
    this.document.activeElement = this;
  }

  querySelectorAll(selector) {
    const descendants = [];
    const visit = (element) => {
      for (const child of element.children) {
        descendants.push(child);
        visit(child);
      }
    };
    visit(this);
    if (selector === 'input[name="permissions"]') {
      return descendants.filter((item) => item.tagName === "INPUT" && item.name === "permissions");
    }
    if (selector === 'input[name="permissions"]:checked') {
      return descendants.filter(
        (item) => item.tagName === "INPUT" && item.name === "permissions" && item.checked,
      );
    }
    return [];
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

class TestDocument {
  constructor() {
    this.activeElement = null;
    this.elements = new Map();
    this.listeners = new Map();
  }

  createElement(tagName) {
    return new TestElement(this, tagName);
  }

  createTextNode(text) {
    const node = new TestElement(this, "#text");
    node.textContent = text;
    return node;
  }

  getElementById(id) {
    return this.elements.get(id) || null;
  }

  addEventListener(name, listener) {
    this.listeners.set(name, listener);
  }

  register(id, tagName = "div") {
    const element = new TestElement(this, tagName, id);
    this.elements.set(id, element);
    return element;
  }
}

function response(status, body = null) {
  return {
    status,
    headers: new Headers(),
    text: async () => (body === null ? "" : JSON.stringify(body)),
  };
}

function findByText(root, tagName, text) {
  if (root.tagName === tagName.toUpperCase() && root.textContent === text) return root;
  for (const child of root.children) {
    const found = findByText(child, tagName, text);
    if (found) return found;
  }
  return null;
}

function findByClass(root, className) {
  if (root.className.split(/\s+/).includes(className)) return root;
  for (const child of root.children) {
    const found = findByClass(child, className);
    if (found) return found;
  }
  return null;
}

function accountCard(root, name) {
  return root.children.find((child) => child.innerText.includes(name));
}

function makePage(document) {
  const tags = {
    "enterprise-select": "select",
    "enterprise-refresh": "button",
    "enterprise-iam-create-form": "form",
    "enterprise-iam-create": "button",
    "enterprise-iam-name": "input",
    "enterprise-iam-create-permissions": "fieldset",
    "enterprise-iam-refresh": "button",
    "enterprise-iam-previous": "button",
    "enterprise-iam-next": "button",
    "enterprise-token-copy": "button",
    "enterprise-token-dismiss": "button",
    "enterprise-endpoint-select": "select",
    "enterprise-model-select": "select",
    "enterprise-session-select": "select",
    "enterprise-session-form": "form",
    "enterprise-followup-form": "form",
    "enterprise-tasks-refresh": "button",
    "enterprise-tasks-previous": "button",
    "enterprise-tasks-next": "button",
    "enterprise-first-task": "textarea",
    "enterprise-followup-task": "textarea",
    "enterprise-runtime-refresh": "button",
    "enterprise-runtime-upgrade": "button",
  };
  const ids = [
    "enterprise-select",
    "enterprise-content",
    "enterprise-loading",
    "enterprise-empty",
    "enterprise-error",
    "enterprise-refresh",
    "enterprise-iam-create-form",
    "enterprise-iam-create",
    "enterprise-iam-name",
    "enterprise-iam-create-permissions",
    "enterprise-iam-list",
    "enterprise-iam-loading",
    "enterprise-iam-empty",
    "enterprise-iam-error",
    "enterprise-iam-success",
    "enterprise-iam-refresh",
    "enterprise-iam-pagination",
    "enterprise-iam-previous",
    "enterprise-iam-next",
    "enterprise-iam-page-status",
    "enterprise-token",
    "enterprise-token-value",
    "enterprise-token-expiry",
    "enterprise-token-copy",
    "enterprise-token-dismiss",
    "enterprise-endpoint-select",
    "enterprise-model-select",
    "enterprise-session-select",
    "enterprise-task-forms",
    "enterprise-task-list",
    "enterprise-tasks-loading",
    "enterprise-tasks-error",
    "enterprise-task-pagination",
    "enterprise-tasks-previous",
    "enterprise-tasks-next",
    "enterprise-task-page-status",
    "enterprise-tasks-refresh",
    "enterprise-session-form",
    "enterprise-followup-form",
    "enterprise-first-task",
    "enterprise-followup-task",
    "enterprise-runtime-loading",
    "enterprise-runtime-empty",
    "enterprise-runtime-summary",
    "enterprise-runtime-image",
    "enterprise-runtime-version",
    "enterprise-runtime-state",
    "enterprise-runtime-instances",
    "enterprise-runtime-upgrade-panel",
    "enterprise-runtime-upgrade-hint",
    "enterprise-runtime-upgrade",
    "enterprise-runtime-progress",
    "enterprise-runtime-error",
    "enterprise-runtime-refresh",
  ];
  for (const id of ids) document.register(id, tags[id] || "div");
  for (const permission of [
    "tasks:create",
    "tasks:read",
    "tasks:cancel",
    "tasks:answer",
    "config:read",
    "config:write",
  ]) {
    const input = document.createElement("input");
    input.type = "checkbox";
    input.name = "permissions";
    input.value = permission;
    document.getElementById("enterprise-iam-create-permissions").appendChild(input);
  }
}

function taskResponse(path) {
  if (path.includes("/llm-endpoints")) return response(503, { error: { code: "unavailable", message: "No endpoint" } });
  if (path.includes("/sessions")) return response(503, { error: { code: "unavailable", message: "No runtime" } });
  if (path.includes("/tasks")) return response(503, { error: { code: "unavailable", message: "No runtime" } });
  return null;
}

function lifecycleFetch(state, requests) {
  return async (path, options = {}) => {
    const method = options.method || "GET";
    requests.push({ path, method, body: options.body ? JSON.parse(options.body) : null });
    if (path.endsWith("/enterprises?limit=100")) {
      return response(200, { items: [{ id: "e1", name: "Example" }], total: 1 });
    }
    const task = taskResponse(path);
    if (task) return task;
    const accountList = path.match(/\/e1\/iam-accounts\?limit=100&offset=(\d+)$/);
    if (accountList) {
      const offset = Number(accountList[1]);
      return response(200, {
        items: state.accounts.slice(offset, offset + 100).map((item) => ({ ...item })),
        total: state.accounts.length,
      });
    }
    const credentialList = path.match(
      /\/iam-accounts\/([^/]+)\/credentials\?limit=100&offset=(\d+)$/,
    );
    if (method === "GET" && credentialList) {
      const items = state.credentials[credentialList[1]] || [];
      const offset = Number(credentialList[2]);
      return response(200, {
        items: items.slice(offset, offset + 100).map((item) => ({ ...item })),
        total: items.length,
      });
    }
    if (method === "POST" && path.endsWith("/e1/iam-accounts")) {
      const payload = JSON.parse(options.body);
      state.accounts.unshift({
        id: "a2",
        enterprise_id: "e1",
        name: payload.name,
        permissions: payload.permissions,
        enabled: true,
      });
      state.credentials.a2 = [];
      return response(201, state.accounts[0]);
    }
    const accountUpdate = path.match(/\/iam-accounts\/([^/]+)$/);
    if (method === "PATCH" && accountUpdate) {
      const account = state.accounts.find((item) => item.id === accountUpdate[1]);
      Object.assign(account, JSON.parse(options.body));
      return response(200, { ...account });
    }
    const issue = path.match(/\/iam-accounts\/([^/]+)\/credentials$/);
    if (method === "POST" && issue) {
      const credential = {
        id: "c2",
        iam_account_id: issue[1],
        created_at: "2026-12-09T10:00:00.000Z",
        expires_at: "2027-01-08T10:00:00.000Z",
        revoked_at: null,
      };
      state.credentials[issue[1]].push(credential);
      return response(201, { credential, token: "ei_one-time-token" });
    }
    const revoke = path.match(/\/iam-accounts\/([^/]+)\/credentials\/([^/]+)$/);
    if (method === "DELETE" && revoke) {
      const credential = state.credentials[revoke[1]].find((item) => item.id === revoke[2]);
      credential.revoked_at = "2026-12-09T11:00:00.000Z";
      return response(204);
    }
    throw new Error(`Unexpected request: ${method} ${path}`);
  };
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

async function waitFor(predicate) {
  const deadline = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error("Timed out waiting for page state");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

async function run(scriptPath, mode) {
  const document = new TestDocument();
  makePage(document);
  const requests = [];
  const state = {
    accounts: [
      {
        id: "a1",
        enterprise_id: "e1",
        name: "Automation",
        permissions: ["tasks:create", "tasks:read"],
        enabled: true,
      },
    ],
    credentials: {
      a1: [
        {
          id: "c1",
          iam_account_id: "a1",
          created_at: "2026-12-01T10:00:00.000Z",
          expires_at: "2026-12-31T10:00:00.000Z",
          revoked_at: null,
        },
      ],
    },
  };
  let fetchImpl;
  let pendingAccounts = null;
  const scenario = {};
  if (mode === "lifecycle") {
    fetchImpl = lifecycleFetch(state, requests);
  } else if (mode === "pagination") {
    state.accounts = Array.from({ length: 101 }, (_value, index) => {
      const number = String(index + 1).padStart(3, "0");
      return {
        id: `account-${number}`,
        enterprise_id: "e1",
        name: `Account ${number}`,
        permissions: ["tasks:read"],
        enabled: true,
      };
    });
    state.credentials = Object.fromEntries(state.accounts.map((account) => [account.id, []]));
    state.credentials["account-001"] = Array.from({ length: 101 }, (_value, index) => {
      const number = String(index + 1).padStart(3, "0");
      return {
        id: `credential-${number}`,
        iam_account_id: "account-001",
        created_at: "2026-12-01T10:00:00.000Z",
        expires_at: "2026-12-31T10:00:00.000Z",
        revoked_at: null,
      };
    });
    fetchImpl = lifecycleFetch(state, requests);
  } else if (mode === "stale-selection") {
    pendingAccounts = deferred();
    fetchImpl = async (path, options = {}) => {
      requests.push({ path, method: options.method || "GET" });
      if (path.endsWith("/enterprises?limit=100")) {
        return response(200, {
          items: [
            { id: "e1", name: "First" },
            { id: "e2", name: "Second" },
          ],
          total: 2,
        });
      }
      const task = taskResponse(path);
      if (task) return task;
      if (path.endsWith("/e1/iam-accounts?limit=100&offset=0")) return pendingAccounts.promise;
      if (path.endsWith("/e2/iam-accounts?limit=100&offset=0")) {
        return response(200, {
          items: [{ id: "b1", name: "Second account", permissions: ["tasks:read"], enabled: true }],
          total: 1,
        });
      }
      if (path.includes("/e2/iam-accounts/b1/credentials")) {
        return response(200, { items: [], total: 0 });
      }
      throw new Error(`Unexpected request: ${path}`);
    };
  } else if (mode === "enterprise-refresh-switch") {
    scenario.enterpriseListCalls = 0;
    scenario.pendingEnterpriseRefresh = deferred();
    fetchImpl = async (path, options = {}) => {
      const method = options.method || "GET";
      requests.push({ path, method });
      if (path.endsWith("/enterprises?limit=100")) {
        scenario.enterpriseListCalls += 1;
        if (scenario.enterpriseListCalls === 2) return scenario.pendingEnterpriseRefresh.promise;
        return response(200, {
          items: [
            { id: "e1", name: "First" },
            { id: "e2", name: "Second" },
          ],
          total: 2,
        });
      }
      const task = taskResponse(path);
      if (task) return task;
      if (method === "GET" && path.endsWith("/e1/iam-accounts?limit=100&offset=0")) {
        return response(200, {
          items: [{ id: "a1", name: "First account", permissions: ["tasks:read"], enabled: true }],
          total: 1,
        });
      }
      if (method === "GET" && path.endsWith("/e2/iam-accounts?limit=100&offset=0")) {
        return response(200, {
          items: [{ id: "b1", name: "Second account", permissions: ["tasks:read"], enabled: true }],
          total: 1,
        });
      }
      if (method === "GET" && path.includes("/iam-accounts/a1/credentials")) {
        return response(200, { items: [], total: 0 });
      }
      if (method === "GET" && path.includes("/iam-accounts/b1/credentials")) {
        return response(200, { items: [], total: 0 });
      }
      if (method === "POST" && path.endsWith("/e2/iam-accounts/b1/credentials")) {
        return response(201, {
          credential: {
            id: "d1",
            iam_account_id: "b1",
            created_at: "2026-12-10T10:00:00.000Z",
            expires_at: "2027-01-09T10:00:00.000Z",
            revoked_at: null,
          },
          token: "ei_second-enterprise-token",
        });
      }
      throw new Error(`Unexpected request: ${method} ${path}`);
    };
  } else if (mode === "same-enterprise-order") {
    scenario.pendingRefresh = deferred();
    scenario.accountListCalls = 0;
    fetchImpl = async (path, options = {}) => {
      requests.push({ path, method: options.method || "GET" });
      if (path.endsWith("/enterprises?limit=100")) {
        return response(200, { items: [{ id: "e1", name: "Example" }], total: 1 });
      }
      const task = taskResponse(path);
      if (task) return task;
      if (path.endsWith("/e1/iam-accounts?limit=100&offset=0")) {
        scenario.accountListCalls += 1;
        if (scenario.accountListCalls === 1) {
          return response(200, {
            items: [{ id: "a1", name: "Initial account", permissions: ["tasks:read"], enabled: true }],
            total: 1,
          });
        }
        if (scenario.accountListCalls === 2) return scenario.pendingRefresh.promise;
        return response(200, {
          items: [{ id: "a1", name: "Newest account", permissions: ["tasks:read"], enabled: true }],
          total: 1,
        });
      }
      if (path.includes("/iam-accounts/a1/credentials?limit=100&offset=0")) {
        return response(200, { items: [], total: 0 });
      }
      throw new Error(`Unexpected request: ${path}`);
    };
  } else if (mode === "failure-states") {
    let createAttempt = 0;
    let sessionExpired = false;
    scenario.expireSession = () => {
      sessionExpired = true;
    };
    fetchImpl = async (path, options = {}) => {
      const method = options.method || "GET";
      requests.push({ path, method, body: options.body ? JSON.parse(options.body) : null });
      if (path.endsWith("/enterprises?limit=100")) {
        return response(200, { items: [{ id: "e1", name: "Example" }], total: 1 });
      }
      const task = taskResponse(path);
      if (task) return task;
      if (method === "GET" && path.endsWith("/e1/iam-accounts?limit=100&offset=0")) {
        if (sessionExpired) {
          return response(401, { error: { code: "unauthorized", message: "authentication required" } });
        }
        return response(200, { items: state.accounts, total: state.accounts.length });
      }
      if (method === "GET" && path.includes("/iam-accounts/a1/credentials?limit=100&offset=0")) {
        return response(200, { items: [], total: 0 });
      }
      if (method === "POST" && path.endsWith("/e1/iam-accounts")) {
        createAttempt += 1;
        if (createAttempt === 1) {
          return response(400, { error: { code: "bad_request", message: "name is invalid" } });
        }
        if (createAttempt === 2) {
          return response(503, { error: { code: "unavailable", message: "database unavailable" } });
        }
        throw new Error("connection ended before the create response");
      }
      if (method === "POST" && path.endsWith("/iam-accounts/a1/credentials")) {
        throw new Error("connection ended before the credential response");
      }
      throw new Error(`Unexpected request: ${method} ${path}`);
    };
  } else {
    throw new Error(`Unknown mode: ${mode}`);
  }

  let requestSequence = 0;
  const navigations = [];
  const context = vm.createContext({
    Array,
    console,
    crypto: { randomUUID: () => `request-key-${++requestSequence}` },
    document,
    Element: TestElement,
    fetch: fetchImpl,
    Headers,
    navigator: { clipboard: { writeText: async () => {} } },
    setInterval,
    clearInterval,
    setTimeout,
    URLSearchParams,
    window: {
      confirm: () => true,
      location: {
        pathname: "/services",
        search: "",
        assign(target) {
          navigations.push(target);
        },
      },
    },
  });
  const source = await readFile(scriptPath, "utf8");
  vm.runInContext(source, context, { filename: scriptPath });

  if (mode === "stale-selection") {
    const initial = context.initEnterpriseTasks();
    await waitFor(() =>
      requests.some((item) => item.path.endsWith("/e1/iam-accounts?limit=100&offset=0")),
    );
    document.getElementById("enterprise-token").hidden = false;
    document.getElementById("enterprise-token-value").textContent = "ei_old-enterprise-token";
    const select = document.getElementById("enterprise-select");
    select.value = "e2";
    await select.trigger("change");
    pendingAccounts.resolve(response(200, {
      items: [{ id: "a1", name: "First account", permissions: ["tasks:create"], enabled: true }],
      total: 1,
    }));
    await initial;
    return {
      selected: select.value,
      iamText: document.getElementById("enterprise-iam-list").innerText,
      tokenHidden: document.getElementById("enterprise-token").hidden,
      tokenValue: document.getElementById("enterprise-token-value").textContent,
    };
  }

  if (mode === "enterprise-refresh-switch") {
    await context.initEnterpriseTasks();
    const refresh = document.getElementById("enterprise-refresh").trigger("click");
    await waitFor(() => scenario.enterpriseListCalls === 2);
    const select = document.getElementById("enterprise-select");
    select.value = "e2";
    await select.trigger("change");
    const card = accountCard(document.getElementById("enterprise-iam-list"), "Second account");
    await findByText(card, "button", "Issue credential").click();
    scenario.pendingEnterpriseRefresh.resolve(response(200, {
      items: [
        { id: "e1", name: "First" },
        { id: "e2", name: "Second" },
      ],
      total: 2,
    }));
    await refresh;
    return {
      selected: select.value,
      iamText: document.getElementById("enterprise-iam-list").innerText,
      tokenHidden: document.getElementById("enterprise-token").hidden,
      tokenValue: document.getElementById("enterprise-token-value").textContent,
    };
  }

  if (mode === "same-enterprise-order") {
    await context.initEnterpriseTasks();
    const refresh = document.getElementById("enterprise-iam-refresh");
    const earlierRefresh = refresh.trigger("click");
    await waitFor(() => scenario.accountListCalls === 2);
    await refresh.trigger("click");
    scenario.pendingRefresh.resolve(response(200, {
      items: [{ id: "a1", name: "Older account", permissions: ["tasks:read"], enabled: true }],
      total: 1,
    }));
    await earlierRefresh;
    return { iamText: document.getElementById("enterprise-iam-list").innerText };
  }

  if (mode === "pagination") {
    await context.initEnterpriseTasks();
    const iamList = document.getElementById("enterprise-iam-list");
    const firstAccountPage = {
      status: document.getElementById("enterprise-iam-page-status").textContent,
      text: iamList.innerText,
    };
    await document.getElementById("enterprise-iam-next").click();
    let card = accountCard(iamList, "Account 101");
    await findByText(card, "button", "Disable account").click();
    const secondAccountPage = {
      status: document.getElementById("enterprise-iam-page-status").textContent,
      text: iamList.innerText,
    };
    document.getElementById("enterprise-iam-name").value = "Newest account";
    document
      .getElementById("enterprise-iam-create-permissions")
      .querySelectorAll('input[name="permissions"]')[0].checked = true;
    await document.getElementById("enterprise-iam-create-form").trigger("submit");
    const pageAfterCreate = {
      status: document.getElementById("enterprise-iam-page-status").textContent,
      text: iamList.innerText,
    };
    card = accountCard(iamList, "Account 001");
    await findByText(card, "button", "Next").click();
    card = accountCard(iamList, "Account 001");
    await findByText(card, "button", "Revoke").click();
    card = accountCard(iamList, "Account 001");
    return {
      firstAccountPage,
      secondAccountPage,
      pageAfterCreate,
      credentialText: card.innerText,
    };
  }

  if (mode === "failure-states") {
    await context.initEnterpriseTasks();
    const createForm = document.getElementById("enterprise-iam-create-form");
    document.getElementById("enterprise-iam-name").value = "Invalid account";
    document
      .getElementById("enterprise-iam-create-permissions")
      .querySelectorAll('input[name="permissions"]')[0].checked = true;
    const errors = [];
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await createForm.trigger("submit");
      errors.push(document.getElementById("enterprise-iam-error").textContent);
    }
    const card = accountCard(document.getElementById("enterprise-iam-list"), "Automation");
    await findByText(card, "button", "Issue credential").click();
    const credentialError = document.getElementById("enterprise-iam-error").textContent;
    scenario.expireSession();
    await document.getElementById("enterprise-iam-refresh").click();
    return {
      errors,
      credentialError,
      navigations,
      mutationPaths: requests
        .filter((item) => item.method !== "GET")
        .map((item) => item.path),
    };
  }

  await context.initEnterpriseTasks();
  const iamList = document.getElementById("enterprise-iam-list");
  const initialIamText = iamList.innerText;
  const taskErrorVisible = !document.getElementById("enterprise-tasks-error").hidden;

  document.getElementById("enterprise-iam-name").value = "Reporter";
  const createPermissions = document
    .getElementById("enterprise-iam-create-permissions")
    .querySelectorAll('input[name="permissions"]');
  createPermissions[0].checked = true;
  createPermissions[1].checked = true;
  await document.getElementById("enterprise-iam-create-form").trigger("submit");

  let card = accountCard(iamList, "Automation");
  await findByText(card, "button", "Disable account").click();

  card = accountCard(iamList, "Automation");
  const editForm = findByClass(card, "enterprise-iam-edit");
  findByClass(editForm, "enterprise-field").children[1].value = "Automation updated";
  await editForm.trigger("submit");

  card = accountCard(iamList, "Automation updated");
  await findByText(card, "button", "Issue credential").click();
  const tokenShown = {
    hidden: document.getElementById("enterprise-token").hidden,
    value: document.getElementById("enterprise-token-value").textContent,
  };
  await document.getElementById("enterprise-refresh").click();
  const tokenAfterEnterpriseRefresh = {
    hidden: document.getElementById("enterprise-token").hidden,
    value: document.getElementById("enterprise-token-value").textContent,
  };
  await document.getElementById("enterprise-token-dismiss").click();

  card = accountCard(iamList, "Automation updated");
  await findByText(card, "button", "Revoke").click();

  return {
    initialIamText,
    taskErrorVisible,
    finalIamText: iamList.innerText,
    tokenShown,
    tokenAfterEnterpriseRefresh,
    tokenCleared: document.getElementById("enterprise-token-value").textContent,
    accounts: state.accounts,
    credentials: state.credentials,
    mutations: requests.filter((item) => item.method !== "GET"),
  };
}

const result = await run(process.argv[2], process.argv[3]);
process.stdout.write(JSON.stringify(result));
