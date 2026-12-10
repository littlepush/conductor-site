/* conductor site page behavior (designs/web/navigation.md "S4 conductor website").
   Plain browser JS: one api() helper for the uniform {error:{code,message}} shape,
   one init function per page selected by <body data-page>. User-provided values
   (service names, emails, device names) are only ever placed with textContent. */

"use strict";

/** One API call; resolves {status, body, headers} without throwing on HTTP errors. */
async function api(path, options = {}) {
  const response = await fetch(path, options);
  let body = null;
  const text = await response.text();
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  return { status: response.status, body, headers: response.headers };
}

function postJson(path, payload) {
  return api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

function requestKeyFor(state, fingerprint) {
  const serialized = JSON.stringify(fingerprint);
  if (state.fingerprint !== serialized) {
    state.fingerprint = serialized;
    state.key = crypto.randomUUID();
  }
  return state.key;
}

function clearRequestKey(state) {
  state.fingerprint = null;
  state.key = null;
}

/** "code · message" of the uniform error body (or a fallback when the body is not that shape). */
function errorText(body, fallback) {
  const code = body && body.error && typeof body.error.code === "string" ? body.error.code : "error";
  const message =
    body && body.error && typeof body.error.message === "string" ? body.error.message : fallback;
  return `${code} · ${message}`;
}

/** Remaining seconds of a 429 answer (Retry-After header; at least one). */
function retryAfterSeconds(headers) {
  const raw = Number(headers.get("Retry-After"));
  return Number.isFinite(raw) && raw > 0 ? raw : 1;
}

const ACTIVATION_NEXT_PATTERN = /^\/activate\?code=[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}$/;

/** External and password sign-in share the server's documented return targets. */
function safeNext(raw) {
  return raw === "/services" ||
    (typeof raw === "string" && ACTIVATION_NEXT_PATTERN.test(raw))
    ? raw
    : "/services";
}

function nextPage() {
  return safeNext(new URLSearchParams(window.location.search).get("next"));
}

function goToLogin() {
  const current = window.location.pathname + window.location.search;
  window.location.assign(`/login?next=${encodeURIComponent(current)}`);
}

/** Keep the login/register link on the same validated return target. */
function syncAuthLinks() {
  const rawNext = new URLSearchParams(window.location.search).get("next");
  if (rawNext === null) return;
  const next = safeNext(rawNext);
  for (const link of document.querySelectorAll("[data-auth-link]")) {
    link.href = `/${link.dataset.authLink}?next=${encodeURIComponent(next)}`;
  }
}

function setFieldError(inputId, errorId, message) {
  const input = document.getElementById(inputId);
  const error = document.getElementById(errorId);
  if (input) input.classList.add("field-invalid");
  error.textContent = message;
  error.hidden = false;
}

function clearFieldErrors() {
  for (const id of ["email-error", "password-error"]) {
    const el = document.getElementById(id);
    if (el) {
      el.hidden = true;
      el.textContent = "";
    }
  }
  for (const id of ["email", "password"]) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("field-invalid");
  }
}

/** "2026-11-22T14:02:03.000Z" -> "2026-11-22 14:02 UTC"; empty stays an em dash. */
function formatLastSeen(value) {
  if (typeof value !== "string" || !value.length) return "—";
  const match = value.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/);
  return match ? `${match[1]} ${match[2]} UTC` : "—";
}

/* ---- product home ---- */

async function initHomePage() {
  const accountState = document.getElementById("home-account-state");

  function addText(text, className = "") {
    const value = document.createElement("span");
    value.className = className;
    value.textContent = text;
    accountState.appendChild(value);
  }

  function addLink(text, href) {
    const link = document.createElement("a");
    link.className = "home-sign-in";
    link.href = href;
    link.textContent = text;
    accountState.appendChild(link);
  }

  function showChecking() {
    accountState.replaceChildren();
    accountState.setAttribute("aria-busy", "true");
    addText("Checking account…");
  }

  function showSignedIn(email) {
    accountState.replaceChildren();
    accountState.setAttribute("aria-busy", "false");
    addText(email, "home-account-email");
    addLink("Services", "/services");
  }

  function showSignedOut() {
    accountState.replaceChildren();
    accountState.setAttribute("aria-busy", "false");
    addLink("Sign in", "/login");
  }

  function showUnavailable() {
    accountState.replaceChildren();
    accountState.setAttribute("aria-busy", "false");
    addText("Account unavailable.");
    const retry = document.createElement("button");
    retry.className = "home-account-retry";
    retry.type = "button";
    retry.textContent = "Retry";
    retry.addEventListener("click", loadAccount);
    accountState.appendChild(retry);
  }

  async function loadAccount() {
    showChecking();
    try {
      const result = await api("/api/conductor/me");
      const email = result.body && result.body.user && result.body.user.email;
      if (result.status === 200 && typeof email === "string" && email.length > 0) {
        showSignedIn(email);
      } else if (result.status === 401) {
        showSignedOut();
      } else {
        showUnavailable();
      }
    } catch {
      showUnavailable();
    }
  }

  await loadAccount();
}

/* ---- login / register (S4.1 / S4.2) ---- */

const EXTERNAL_CALLBACK_ERRORS = {
  cancelled: "Sign-in was cancelled.",
  expired: "Sign-in expired. Try again.",
  email_required: "A verified email address is required.",
  account_exists: "Use your existing sign-in method for this email.",
  provider_error: "Sign-in failed. Try again.",
};

const EXTERNAL_PROVIDER_IDS = new Set(["google", "github", "oidc"]);

function externalCallbackMessage() {
  const code = new URLSearchParams(window.location.search).get("error");
  return Object.hasOwn(EXTERNAL_CALLBACK_ERRORS, code) ? EXTERNAL_CALLBACK_ERRORS[code] : "";
}

function externalProviders(body) {
  if (!body || !Array.isArray(body.providers)) return null;
  const seen = new Set();
  const providers = [];
  for (const item of body.providers) {
    if (
      !item ||
      typeof item !== "object" ||
      !EXTERNAL_PROVIDER_IDS.has(item.id) ||
      seen.has(item.id) ||
      typeof item.display_name !== "string" ||
      item.display_name.length === 0
    ) {
      return null;
    }
    seen.add(item.id);
    providers.push({ id: item.id, displayName: item.display_name });
  }
  return providers;
}

function providerIconLabel(providerId) {
  if (providerId === "github") return "GH";
  if (providerId === "oidc") return "SSO";
  return "G";
}

async function initExternalAuth() {
  const section = document.getElementById("external-auth");
  const buttons = document.getElementById("external-provider-buttons");
  const divider = document.getElementById("auth-divider");
  const status = document.getElementById("external-auth-status");
  const message = document.getElementById("external-auth-message");
  const retry = document.getElementById("external-auth-retry");
  const callbackMessage = externalCallbackMessage();
  let providerCooldownTimer = null;

  function showStatus(text, { boxed = false, retryable = false } = {}) {
    const lines = Array.isArray(text) ? text : [text];
    section.hidden = false;
    status.hidden = false;
    status.classList.toggle("external-auth-status-boxed", boxed);
    message.replaceChildren();
    for (const line of lines) {
      const item = document.createElement("span");
      item.textContent = line;
      message.appendChild(item);
    }
    retry.hidden = !retryable;
  }

  function clearStatus() {
    status.hidden = true;
    status.classList.remove("external-auth-status-boxed");
    message.replaceChildren();
    retry.hidden = true;
  }

  function setButtonsDisabled(disabled) {
    section.setAttribute("aria-busy", String(disabled));
    for (const button of buttons.querySelectorAll("button")) button.disabled = disabled;
  }

  window.addEventListener("pageshow", (event) => {
    if (event.persisted && providerCooldownTimer === null) setButtonsDisabled(false);
  });

  function startProviderCooldown(seconds, body) {
    let remaining = seconds;
    const show = () =>
      showStatus(`${errorText(body, "Sign-in could not be started.")} (retry in ${remaining}s)`);
    show();
    providerCooldownTimer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(providerCooldownTimer);
        providerCooldownTimer = null;
        setButtonsDisabled(false);
        clearStatus();
        return;
      }
      show();
    }, 1000);
  }

  async function startProvider(providerId) {
    if (providerCooldownTimer !== null) return;
    clearStatus();
    setButtonsDisabled(true);
    try {
      const { status: responseStatus, body, headers } = await postJson(
        `/api/conductor/auth/${providerId}/start`,
        { next: nextPage() },
      );
      if (
        responseStatus === 200 &&
        body &&
        typeof body.authorization_url === "string" &&
        body.authorization_url.length > 0
      ) {
        window.location.assign(body.authorization_url);
        return;
      }
      if (responseStatus === 429) {
        startProviderCooldown(retryAfterSeconds(headers), body);
        return;
      }
      setButtonsDisabled(false);
      showStatus(errorText(body, "Sign-in could not be started. Try again."));
    } catch {
      setButtonsDisabled(false);
      showStatus("Sign-in could not be started. Check the connection and try again.");
    }
  }

  function renderProviders(providers) {
    buttons.replaceChildren();
    for (const provider of providers) {
      const button = document.createElement("button");
      button.className = "external-provider-button";
      button.type = "button";

      const icon = document.createElement("span");
      icon.className = "external-provider-icon";
      icon.textContent = providerIconLabel(provider.id);

      const label = document.createElement("span");
      label.className = "external-provider-label";
      label.textContent = `Continue with ${provider.displayName}`;

      const arrow = document.createElement("span");
      arrow.className = "external-provider-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "↗";

      button.append(icon, label, arrow);
      button.addEventListener("click", () => startProvider(provider.id));
      buttons.appendChild(button);
    }
  }

  async function loadProviders() {
    retry.disabled = true;
    try {
      const result = await api("/api/conductor/auth/providers");
      const providers = result.status === 200 ? externalProviders(result.body) : null;
      if (providers === null) throw new Error("invalid provider list");
      renderProviders(providers);
      document.body.dataset.loginState =
        providers.length === 0 ? "password" : providers.length === 1 ? "one-provider" : "providers";
      divider.hidden = providers.length === 0;
      section.hidden = providers.length === 0 && callbackMessage.length === 0;
      if (callbackMessage) showStatus(callbackMessage);
      else clearStatus();
    } catch {
      document.body.dataset.loginState = "provider-error";
      buttons.replaceChildren();
      divider.hidden = true;
      const errors = callbackMessage
        ? [callbackMessage, "Sign-in options could not be loaded."]
        : ["Sign-in options could not be loaded."];
      showStatus(errors, { boxed: true, retryable: true });
    } finally {
      retry.disabled = false;
    }
  }

  retry.addEventListener("click", loadProviders);
  if (callbackMessage) showStatus(callbackMessage);
  await loadProviders();
}

async function initAuthForm(kind) {
  const form = document.getElementById("auth-form");
  const submit = document.getElementById("submit");
  let cooldownTimer = null; // running 429 countdown; the button stays disabled meanwhile

  syncAuthLinks();

  // S4.1: during the 429 wait the submit button stays disabled and the error
  // line counts the remaining seconds down to zero.
  function startCooldown(seconds, body) {
    let remaining = seconds;
    const show = () =>
      setFieldError("password", "password-error", `${errorText(body)} (retry in ${remaining}s)`);
    show();
    cooldownTimer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(cooldownTimer);
        cooldownTimer = null;
        submit.disabled = false;
        return;
      }
      show();
    }, 1000);
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (cooldownTimer !== null) return; // rate-limited: the disabled button guards, so does this
    clearFieldErrors();
    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;
    submit.disabled = true;
    const path = kind === "login" ? "/api/conductor/login" : "/api/conductor/register";
    try {
      const { status, body, headers } = await postJson(path, { email, password });
      if (status === 200 || status === 201) {
        window.location.assign(nextPage());
        return;
      }
      if (status === 429) {
        // Re-enabled by the countdown when the wait is over.
        startCooldown(retryAfterSeconds(headers), body);
      } else {
        submit.disabled = false;
        if (status === 409) {
          setFieldError("email", "email-error", errorText(body, "this email cannot be used"));
        } else if (status === 401) {
          setFieldError("password", "password-error", errorText(body, "email or password is incorrect"));
        } else {
          // 400 and anything unexpected: the length / shape rules live on the password field.
          setFieldError("password", "password-error", errorText(body, "the request was not accepted"));
        }
      }
    } catch {
      // The request never got an answer (network down, TLS failure): the user
      // must be able to retry right here, so the button comes back.
      submit.disabled = false;
      setFieldError(
        "password",
        "password-error",
        "network · the request could not be sent, check the connection and try again",
      );
    }
  });
}

async function initAppLogin() {
  const button = document.getElementById("app-login-continue");
  const error = document.getElementById("app-login-error");
  const providerId = document.body.dataset.providerId;
  const state = document.body.dataset.appState;
  const codeChallenge = document.body.dataset.codeChallenge;

  button.addEventListener("click", async () => {
    button.disabled = true;
    error.hidden = true;
    error.textContent = "";
    try {
      const result = await postJson(`/api/conductor/auth/${providerId}/start`, {
        app: { state, code_challenge: codeChallenge },
      });
      if (
        result.status === 200 &&
        result.body &&
        typeof result.body.authorization_url === "string" &&
        result.body.authorization_url.length > 0
      ) {
        window.location.assign(result.body.authorization_url);
        return;
      }
      button.disabled = false;
      const suffix = result.status === 429
        ? ` (retry in ${retryAfterSeconds(result.headers)}s)`
        : "";
      error.textContent = errorText(result.body, "Sign-in could not be started.") + suffix;
      error.hidden = false;
    } catch {
      button.disabled = false;
      error.textContent = "Sign-in could not be started. Check the connection and try again.";
      error.hidden = false;
    }
  });
}

/* ---- services (S4.3 / S4.3.1 / S4.3.2) ---- */

function serviceRow(item, onDelete) {
  const row = document.createElement("div");
  row.className = "service-row";
  row.tabIndex = -1;

  const name = document.createElement("span");
  name.className = "service-name";
  name.textContent = item.name;
  row.appendChild(name);

  const status = document.createElement("span");
  status.className = "service-status";
  status.dataset.label = "Status";
  const dot = document.createElement("span");
  dot.className = `status-dot ${item.online ? "online" : "offline"}`;
  const label = document.createElement("span");
  label.textContent = item.online ? "Online" : "Offline";
  status.appendChild(dot);
  status.appendChild(label);
  row.appendChild(status);

  const last = document.createElement("span");
  last.className = "service-last";
  last.dataset.label = "Last seen";
  last.textContent = formatLastSeen(item.last_seen_at);
  row.appendChild(last);

  const actions = document.createElement("span");
  actions.className = "service-actions";
  const open = document.createElement("a");
  open.className = "btn btn-primary btn-small";
  open.textContent = "Open Web";
  if (item.online) {
    open.href = item.web_url;
  } else {
    // offline services cannot be opened (navigation.md S4.3)
    open.classList.add("btn-disabled");
    open.setAttribute("aria-disabled", "true");
  }
  actions.appendChild(open);

  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "service-delete";
  remove.setAttribute("aria-label", `Delete ${item.name}`);
  remove.innerHTML =
    '<svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">' +
    '<path d="M2 3.5h10M5.5 3.5v-1.5a1 1 0 0 1 1-1h1a1 1 0 0 1 1 1v1.5M3.5 3.5l0.6 8.2a1 1 0 0 0 1 0.9h3.8a1 1 0 0 0 1-0.9l0.6-8.2M5.8 6v4.2M8.2 6v4.2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  remove.addEventListener("click", () => onDelete(item, remove));
  actions.appendChild(remove);
  row.appendChild(actions);
  return row;
}

async function initServicesPage() {
  const rowsEl = document.getElementById("service-rows");
  const tableEl = document.getElementById("services-table");
  const loadingEl = document.getElementById("services-loading");
  const emptyEl = document.getElementById("services-empty");
  const noteEl = document.getElementById("services-note");
  const titleEl = document.getElementById("services-title");
  const countEl = document.getElementById("services-count");
  const errorEl = document.getElementById("services-error");
  const scrim = document.getElementById("delete-scrim");
  const deleteBody = document.getElementById("delete-body");
  const deleteError = document.getElementById("delete-error");
  const deleteCancel = document.getElementById("delete-cancel");
  const deleteConfirm = document.getElementById("delete-confirm");
  let pendingDelete = null;
  let deleteReturnFocus = null;

  const me = await api("/api/conductor/me");
  if (me.status !== 200) {
    goToLogin();
    return;
  }
  document.getElementById("account-email").textContent = me.body.user.email;

  function render(items) {
    rowsEl.replaceChildren();
    for (const item of items) {
      rowsEl.appendChild(serviceRow(item, openDelete));
    }
    countEl.textContent = String(items.length);
    countEl.hidden = false;
    tableEl.hidden = items.length === 0;
    emptyEl.hidden = items.length > 0;
    noteEl.hidden = items.length === 0;
    loadingEl.hidden = true;
  }

  let list;
  try {
    list = await api("/api/conductor/services");
  } catch {
    tableEl.hidden = true;
    loadingEl.hidden = true;
    errorEl.textContent =
      "network · the request could not be sent, check the connection and try again";
    errorEl.hidden = false;
    return;
  }
  if (list.status === 401) {
    // The session expired between the page load and this call (S4.3): jump to
    // /login and come back to this page afterwards.
    goToLogin();
    return;
  }
  if (list.status !== 200) {
    tableEl.hidden = true;
    loadingEl.hidden = true;
    errorEl.textContent = errorText(list.body, "the service list is unavailable");
    errorEl.hidden = false;
    return;
  }
  render(list.body.items);

  function openDelete(item, returnFocus) {
    pendingDelete = item;
    deleteReturnFocus = returnFocus;
    deleteError.hidden = true;
    deleteConfirm.disabled = false;
    // S4.3.2: one consequence sentence with the service name in it.
    deleteBody.textContent = `Removes ${item.name} and its remote access. The podium on your machine keeps running locally.`;
    scrim.classList.add("modal-open");
    deleteCancel.focus();
  }

  function closeDelete(nextFocus = null) {
    pendingDelete = null;
    scrim.classList.remove("modal-open");
    const focusTarget =
      nextFocus instanceof HTMLElement
        ? nextFocus
        : deleteReturnFocus instanceof HTMLElement && deleteReturnFocus.isConnected
        ? deleteReturnFocus
        : document.getElementById("signout");
    deleteReturnFocus = null;
    focusTarget.focus();
  }

  deleteCancel.addEventListener("click", closeDelete);
  scrim.addEventListener("click", (event) => {
    if (event.target === scrim) closeDelete();
  });
  document.addEventListener("keydown", (event) => {
    if (!scrim.classList.contains("modal-open")) return;
    if (event.key === "Escape") {
      closeDelete();
      return;
    }
    if (event.key !== "Tab") return;
    const focusable = Array.from(
      scrim.querySelectorAll('button:not([disabled]), [href], [tabindex]:not([tabindex="-1"])'),
    );
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  deleteConfirm.addEventListener("click", async () => {
    if (!pendingDelete) return;
    const deletingItem = pendingDelete;
    const deletingReturnFocus = deleteReturnFocus;
    deleteConfirm.disabled = true;
    deleteCancel.focus();
    deleteError.hidden = true;
    try {
      const { status, body } = await api(`/api/conductor/devices/${deletingItem.device_id}`, {
        method: "DELETE",
      });
      if (status === 204) {
        const deletedIndex = list.body.items.findIndex((item) => item.id === deletingItem.id);
        const items = list.body.items.filter((item) => item.id !== deletingItem.id);
        const restoreAfterClosedDialog =
          !scrim.classList.contains("modal-open") && document.activeElement === deletingReturnFocus;
        list.body.items = items;
        render(items);
        const nextIndex = Math.min(deletedIndex, items.length - 1);
        const nextFocus = nextIndex >= 0 ? rowsEl.children[nextIndex] : titleEl;
        if (pendingDelete === deletingItem) {
          closeDelete(nextFocus);
        } else if (pendingDelete) {
          const pendingIndex = items.findIndex((item) => item.id === pendingDelete.id);
          if (pendingIndex >= 0) {
            deleteReturnFocus = rowsEl.children[pendingIndex].querySelector(".service-delete");
          }
        } else if (restoreAfterClosedDialog) {
          nextFocus.focus();
        }
        return;
      }
      if (status === 401) {
        // Session gone while the modal was open (S4.3): login and return.
        goToLogin();
        return;
      }
      if (pendingDelete !== deletingItem) return;
      deleteConfirm.disabled = false;
      deleteError.textContent = errorText(body, "the service could not be removed");
      deleteError.hidden = false;
    } catch {
      // No answer at all: the retry must stay possible in this modal.
      if (pendingDelete !== deletingItem) return;
      deleteConfirm.disabled = false;
      deleteError.textContent =
        "network · the request could not be sent, check the connection and try again";
      deleteError.hidden = false;
    }
  });

  document.getElementById("signout").addEventListener("click", async () => {
    const button = document.getElementById("signout");
    button.disabled = true;
    try {
      const { status, body } = await api("/api/conductor/logout", { method: "POST" });
      if (status === 204) {
        // The server revoked the session and cleared the cookie: home (S4.3).
        window.location.assign("/");
        return;
      }
      if (status === 401) {
        // 401 means the server had no live session to revoke — the account is
        // already signed out (or the session expired), so home is correct.
        window.location.assign("/");
        return;
      }
      // The server kept the session alive: leaving would pretend a sign-out
      // that did not happen, so the user stays and can retry.
      button.disabled = false;
      errorEl.textContent = errorText(body, "the sign-out did not go through, try again");
      errorEl.hidden = false;
    } catch {
      // No answer at all: the session may still be alive, so the user stays.
      button.disabled = false;
      errorEl.textContent =
        "network · the request could not be sent, check the connection and try again";
      errorEl.hidden = false;
    }
  });
}

async function initTeamTasks() {
  const prefix = "/api/conductor/team/v1";
  const teamSelect = document.getElementById("team-select");
  const teamContent = document.getElementById("team-content");
  const teamLoading = document.getElementById("team-loading");
  const teamEmpty = document.getElementById("team-empty");
  const teamError = document.getElementById("team-error");
  const teamRefresh = document.getElementById("team-refresh");
  const teamCreateForm = document.getElementById("team-create-form");
  const teamCreateName = document.getElementById("team-create-name");
  const teamCreateButton = document.getElementById("team-create");
  const teamRenameForm = document.getElementById("team-rename-form");
  const teamRenameName = document.getElementById("team-rename-name");
  const teamRenameButton = document.getElementById("team-rename");
  const teamOwnerControls = document.getElementById("team-owner-controls");
  const iamCreateForm = document.getElementById("team-iam-create-form");
  const iamCreateButton = document.getElementById("team-iam-create");
  const iamName = document.getElementById("team-iam-name");
  const iamCreatePermissions = document.getElementById("team-iam-create-permissions");
  const iamList = document.getElementById("team-iam-list");
  const iamLoading = document.getElementById("team-iam-loading");
  const iamEmpty = document.getElementById("team-iam-empty");
  const iamError = document.getElementById("team-iam-error");
  const iamSuccess = document.getElementById("team-iam-success");
  const iamRefresh = document.getElementById("team-iam-refresh");
  const iamPagination = document.getElementById("team-iam-pagination");
  const iamPreviousPage = document.getElementById("team-iam-previous");
  const iamNextPage = document.getElementById("team-iam-next");
  const iamPageStatus = document.getElementById("team-iam-page-status");
  const tokenPanel = document.getElementById("team-token");
  const tokenValue = document.getElementById("team-token-value");
  const tokenExpiry = document.getElementById("team-token-expiry");
  const tokenCopy = document.getElementById("team-token-copy");
  const tokenDismiss = document.getElementById("team-token-dismiss");
  const endpointSelect = document.getElementById("team-endpoint-select");
  const modelSelect = document.getElementById("team-model-select");
  const sessionSelect = document.getElementById("team-session-select");
  const taskList = document.getElementById("team-task-list");
  const taskLoading = document.getElementById("team-tasks-loading");
  const taskError = document.getElementById("team-tasks-error");
  const runtimeRefresh = document.getElementById("team-runtime-refresh");
  const runtimeLoading = document.getElementById("team-runtime-loading");
  const runtimeEmpty = document.getElementById("team-runtime-empty");
  const runtimeSummary = document.getElementById("team-runtime-summary");
  const runtimeImage = document.getElementById("team-runtime-image");
  const runtimeVersion = document.getElementById("team-runtime-version");
  const runtimeState = document.getElementById("team-runtime-state");
  const runtimeInstances = document.getElementById("team-runtime-instances");
  const runtimeUpgradePanel = document.getElementById("team-runtime-upgrade-panel");
  const runtimeUpgradeHint = document.getElementById("team-runtime-upgrade-hint");
  const runtimeUpgradeButton = document.getElementById("team-runtime-upgrade");
  const runtimeProgress = document.getElementById("team-runtime-progress");
  const runtimeError = document.getElementById("team-runtime-error");
  const pagination = document.getElementById("team-task-pagination");
  const previousPage = document.getElementById("team-tasks-previous");
  const nextPage = document.getElementById("team-tasks-next");
  const pageStatus = document.getElementById("team-task-page-status");
  const taskPageSize = 100;
  const iamPageSize = 100;
  const iamPermissions = [
    ["tasks:create", "Create tasks"],
    ["tasks:read", "Read tasks"],
    ["tasks:cancel", "Cancel tasks"],
    ["tasks:answer", "Answer tasks"],
    ["config:read", "Read configuration"],
    ["config:write", "Change configuration"],
  ];
  const sessionRequest = { fingerprint: null, key: null };
  const followupRequest = { fingerprint: null, key: null };
  const upgradeRequest = { fingerprint: null, key: null };
  let taskOffset = 0;
  let iamAccountOffset = 0;
  let endpoints = [];
  let selectionVersion = 0;
  let iamLoadVersion = 0;
  let credentialRequestPending = false;
  let runtimePollTimer = null;
  let runtimeDefaultImageId = null;
  let teamsById = new Map();
  const credentialOffsets = new Map();

  const teamPathFor = (teamId, suffix) =>
    `${prefix}/teams/${encodeURIComponent(teamId)}${suffix}`;

  const teamPath = (suffix) => teamPathFor(teamSelect.value, suffix);

  function selectedContext() {
    return { teamId: teamSelect.value, version: selectionVersion };
  }

  function contextIsCurrent(context) {
    return (
      context.version === selectionVersion && context.teamId === teamSelect.value
    );
  }

  function iamLoadIsCurrent(context, loadVersion) {
    return contextIsCurrent(context) && loadVersion === iamLoadVersion;
  }

  function fillSelect(select, items, label) {
    select.replaceChildren();
    for (const item of items) {
      const option = document.createElement("option");
      option.value = item.id;
      option.textContent = label(item);
      select.appendChild(option);
    }
    select.disabled = items.length === 0;
  }

  function syncTeamManagement() {
    const team = teamsById.get(teamSelect.value);
    const isOwner = team?.role === "owner";
    teamRenameForm.hidden = !isOwner;
    teamOwnerControls.hidden = !isOwner;
    teamRenameName.value = isOwner ? team.name : "";
  }

  function showTaskError(body, fallback) {
    taskError.textContent = errorText(body, fallback);
    taskError.hidden = false;
  }

  function clearIamFeedback() {
    iamError.hidden = true;
    iamError.textContent = "";
    iamSuccess.hidden = true;
    iamSuccess.textContent = "";
  }

  function showIamError(body, fallback) {
    iamSuccess.hidden = true;
    iamError.textContent = errorText(body, fallback);
    iamError.hidden = false;
  }

  function showIamMessage(message) {
    iamError.hidden = true;
    iamSuccess.textContent = message;
    iamSuccess.hidden = false;
  }

  function clearIssuedToken() {
    tokenPanel.hidden = true;
    tokenValue.textContent = "";
    tokenExpiry.textContent = "";
  }

  function showIssuedToken(token, credential) {
    tokenValue.textContent = token;
    tokenExpiry.textContent = `Expires ${formatLastSeen(credential.expires_at)}`;
    tokenPanel.hidden = false;
    tokenCopy.focus();
  }

  function selectedPermissions(container) {
    return Array.from(container.querySelectorAll('input[name="permissions"]:checked')).map(
      (input) => input.value,
    );
  }

  function permissionFields(selected) {
    const fieldset = document.createElement("fieldset");
    fieldset.className = "team-permissions";
    const legend = document.createElement("legend");
    legend.textContent = "Permissions";
    fieldset.appendChild(legend);
    const selectedSet = new Set(selected);
    for (const [value, text] of iamPermissions) {
      const label = document.createElement("label");
      const input = document.createElement("input");
      input.type = "checkbox";
      input.name = "permissions";
      input.value = value;
      input.checked = selectedSet.has(value);
      label.append(input, document.createTextNode(` ${text}`));
      fieldset.appendChild(label);
    }
    return fieldset;
  }

  function setCredentialRequestPending(pending) {
    credentialRequestPending = pending;
    teamSelect.disabled = pending;
    teamRefresh.disabled = pending;
    iamRefresh.disabled = pending;
  }

  function responseNeedsLogin(result) {
    if (result.status !== 401) return false;
    goToLogin();
    return true;
  }

  function credentialRow(account, credential, context) {
    const row = document.createElement("div");
    row.className = "team-credential-row";

    const details = document.createElement("div");
    const identifier = document.createElement("code");
    identifier.textContent = credential.id;
    const metadata = document.createElement("small");
    metadata.textContent = credential.revoked_at
      ? `Revoked ${formatLastSeen(credential.revoked_at)}`
      : `Expires ${formatLastSeen(credential.expires_at)}`;
    details.append(identifier, metadata);
    row.appendChild(details);

    if (!credential.revoked_at) {
      const revoke = document.createElement("button");
      revoke.className = "btn btn-danger btn-small";
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", async () => {
        if (!window.confirm("Revoke this credential? Programs using it will lose access immediately.")) {
          return;
        }
        revoke.disabled = true;
        clearIamFeedback();
        try {
          const result = await api(
            teamPathFor(
              context.teamId,
              `/iam-accounts/${encodeURIComponent(account.id)}/credentials/${encodeURIComponent(credential.id)}`,
            ),
            { method: "DELETE" },
          );
          if (!contextIsCurrent(context)) return;
          if (responseNeedsLogin(result)) return;
          if (result.status !== 204) {
            revoke.disabled = false;
            showIamError(result.body, "The credential could not be revoked.");
            return;
          }
          showIamMessage("Credential revoked.");
          await loadIamAccounts(context);
        } catch {
          if (!contextIsCurrent(context)) return;
          revoke.disabled = false;
          showIamError(null, "The credential revocation could not be confirmed. Refresh before retrying.");
        }
      });
      row.appendChild(revoke);
    }
    return row;
  }

  function iamAccountCard(account, credentialPage, context) {
    const card = document.createElement("article");
    card.className = "team-iam-account";

    const heading = document.createElement("div");
    heading.className = "team-iam-account-heading";
    const title = document.createElement("strong");
    title.textContent = account.name;
    const state = document.createElement("span");
    state.className = account.enabled ? "team-state enabled" : "team-state disabled";
    state.textContent = account.enabled ? "Enabled" : "Disabled";
    heading.append(title, state);
    card.appendChild(heading);

    const editForm = document.createElement("form");
    editForm.className = "team-iam-edit";
    const nameLabel = document.createElement("label");
    nameLabel.className = "team-field";
    const nameText = document.createElement("span");
    nameText.textContent = "Account name";
    const nameInput = document.createElement("input");
    nameInput.maxLength = 80;
    nameInput.required = true;
    nameInput.value = account.name;
    nameLabel.append(nameText, nameInput);
    const permissions = permissionFields(account.permissions);
    const editActions = document.createElement("div");
    editActions.className = "team-inline-actions";
    const save = document.createElement("button");
    save.className = "btn btn-primary btn-small";
    save.type = "submit";
    save.textContent = "Save changes";
    const toggle = document.createElement("button");
    toggle.className = account.enabled ? "btn btn-danger btn-small" : "btn btn-ghost btn-small";
    toggle.type = "button";
    toggle.textContent = account.enabled ? "Disable account" : "Enable account";
    editActions.append(save, toggle);
    editForm.append(nameLabel, permissions, editActions);
    card.appendChild(editForm);

    editForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const chosen = selectedPermissions(permissions);
      if (chosen.length === 0) {
        showIamError(null, "Select at least one permission.");
        return;
      }
      save.disabled = true;
      clearIamFeedback();
      try {
        const result = await api(
          teamPathFor(context.teamId, `/iam-accounts/${encodeURIComponent(account.id)}`),
          {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: nameInput.value, permissions: chosen }),
          },
        );
        if (!contextIsCurrent(context)) return;
        if (responseNeedsLogin(result)) return;
        if (result.status !== 200) {
          save.disabled = false;
          showIamError(result.body, "The IAM account changes were not accepted.");
          return;
        }
        showIamMessage("IAM account updated.");
        await loadIamAccounts(context);
      } catch {
        if (!contextIsCurrent(context)) return;
        save.disabled = false;
        showIamError(null, "The account update could not be confirmed. Refresh before retrying.");
      }
    });

    toggle.addEventListener("click", async () => {
      toggle.disabled = true;
      clearIamFeedback();
      try {
        const result = await api(
          teamPathFor(context.teamId, `/iam-accounts/${encodeURIComponent(account.id)}`),
          {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: !account.enabled }),
          },
        );
        if (!contextIsCurrent(context)) return;
        if (responseNeedsLogin(result)) return;
        if (result.status !== 200) {
          toggle.disabled = false;
          showIamError(result.body, "The IAM account state could not be changed.");
          return;
        }
        showIamMessage(account.enabled ? "IAM account disabled." : "IAM account enabled.");
        await loadIamAccounts(context);
      } catch {
        if (!contextIsCurrent(context)) return;
        toggle.disabled = false;
        showIamError(null, "The account state change could not be confirmed. Refresh before retrying.");
      }
    });

    const credentialSection = document.createElement("section");
    credentialSection.className = "team-credentials";
    const credentialTitle = document.createElement("h3");
    credentialTitle.textContent = "Credentials";
    const issueControls = document.createElement("div");
    issueControls.className = "team-credential-issue";
    const lifetimeLabel = document.createElement("label");
    lifetimeLabel.className = "team-field";
    const lifetimeText = document.createElement("span");
    lifetimeText.textContent = "Lifetime";
    const lifetime = document.createElement("select");
    for (const [value, text] of [
      ["3600", "1 hour"],
      ["86400", "1 day"],
      ["2592000", "30 days"],
      ["7776000", "90 days"],
    ]) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = text;
      if (value === "2592000") option.selected = true;
      lifetime.appendChild(option);
    }
    lifetimeLabel.append(lifetimeText, lifetime);
    const issue = document.createElement("button");
    issue.className = "btn btn-primary btn-small";
    issue.type = "button";
    issue.textContent = "Issue credential";
    issueControls.append(lifetimeLabel, issue);
    const credentialList = document.createElement("div");
    credentialList.className = "team-credential-list";
    if (credentialPage === null) {
      issue.disabled = true;
      const unavailable = document.createElement("small");
      unavailable.textContent = "Credential list unavailable. Refresh IAM before issuing another credential.";
      credentialList.appendChild(unavailable);
    } else if (credentialPage.items.length === 0) {
      const noCredentials = document.createElement("small");
      noCredentials.textContent = "No credentials issued.";
      credentialList.appendChild(noCredentials);
    } else {
      for (const credential of credentialPage.items) {
        credentialList.appendChild(credentialRow(account, credential, context));
      }
    }
    credentialSection.append(credentialTitle, issueControls, credentialList);
    if (credentialPage !== null && credentialPage.total > iamPageSize) {
      const credentialPagination = document.createElement("div");
      credentialPagination.className = "team-task-pagination";
      const previous = document.createElement("button");
      previous.className = "btn btn-ghost btn-small";
      previous.type = "button";
      previous.textContent = "Previous";
      previous.disabled = credentialPage.offset === 0;
      const status = document.createElement("span");
      const first = credentialPage.offset + 1;
      status.textContent = `${first}–${credentialPage.offset + credentialPage.items.length} of ${credentialPage.total}`;
      const next = document.createElement("button");
      next.className = "btn btn-ghost btn-small";
      next.type = "button";
      next.textContent = "Next";
      next.disabled = credentialPage.offset + credentialPage.items.length >= credentialPage.total;
      previous.addEventListener("click", async () => {
        credentialOffsets.set(account.id, Math.max(0, credentialPage.offset - iamPageSize));
        await loadIamAccounts(context);
      });
      next.addEventListener("click", async () => {
        credentialOffsets.set(account.id, credentialPage.offset + iamPageSize);
        await loadIamAccounts(context);
      });
      credentialPagination.append(previous, status, next);
      credentialSection.appendChild(credentialPagination);
    }
    card.appendChild(credentialSection);

    issue.addEventListener("click", async () => {
      if (credentialRequestPending) return;
      clearIamFeedback();
      clearIssuedToken();
      issue.disabled = true;
      setCredentialRequestPending(true);
      try {
        const result = await postJson(
          teamPathFor(
            context.teamId,
            `/iam-accounts/${encodeURIComponent(account.id)}/credentials`,
          ),
          { ttl_seconds: Number(lifetime.value) },
        );
        if (!contextIsCurrent(context)) return;
        if (responseNeedsLogin(result)) return;
        if (
          result.status !== 201 ||
          !result.body ||
          typeof result.body.token !== "string" ||
          !result.body.credential
        ) {
          issue.disabled = false;
          showIamError(result.body, "The credential was not issued.");
          return;
        }
        showIssuedToken(result.body.token, result.body.credential);
        showIamMessage("Credential issued. Copy the Token before closing it.");
        await loadIamAccounts(context);
      } catch {
        if (!contextIsCurrent(context)) return;
        issue.disabled = false;
        showIamError(null, "Credential issuance could not be confirmed. Refresh before retrying.");
      } finally {
        if (contextIsCurrent(context)) setCredentialRequestPending(false);
      }
    });

    return card;
  }

  function syncModels() {
    const endpoint = endpoints.find((item) => item.id === endpointSelect.value);
    const models = endpoint && Array.isArray(endpoint.models) ? endpoint.models : [];
    fillSelect(
      modelSelect,
      models.map((model) => ({ id: model })),
      (item) => item.id,
    );
  }

  async function showTaskDetail(taskId, target) {
    try {
      const result = await api(teamPath(`/tasks/${encodeURIComponent(taskId)}`));
      if (responseNeedsLogin(result)) return;
      if (result.status !== 200) {
        target.textContent = errorText(result.body, "Task details are unavailable.");
        return;
      }
      const task = result.body;
      const parts = [];
      if (task.response) parts.push(task.response);
      if (task.waiting) parts.push(`Waiting: ${task.waiting.title || task.waiting.description}`);
      if (task.error) parts.push(`${task.error.code} · ${task.error.message}`);
      target.textContent = parts.join("\n") || "No response yet.";
    } catch {
      target.textContent = "network · Task details could not be loaded.";
    }
  }

  function renderTasks(items) {
    taskList.replaceChildren();
    const terminal = new Set(["completed", "failed", "cancelled", "timed_out", "incomplete"]);
    for (const task of items) {
      const row = document.createElement("div");
      row.className = "team-task-row";
      const summary = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = `${task.state} · session ${task.session_id}`;
      const metadata = document.createElement("small");
      metadata.textContent = `turn ${task.session_seq} · ${task.queue_reason || task.phase || task.observation}`;
      summary.append(title, metadata);
      const detailsButton = document.createElement("button");
      detailsButton.className = "btn btn-ghost btn-small";
      detailsButton.type = "button";
      detailsButton.textContent = "Details";
      const detail = document.createElement("div");
      detail.className = "team-task-detail";
      detail.hidden = true;
      detailsButton.addEventListener("click", async () => {
        detail.hidden = false;
        detail.textContent = "Loading…";
        await showTaskDetail(task.id, detail);
      });
      row.append(summary, detailsButton);
      if (!terminal.has(task.state)) {
        const cancel = document.createElement("button");
        cancel.className = "btn btn-danger btn-small";
        cancel.type = "button";
        cancel.textContent = "Cancel";
        cancel.addEventListener("click", async () => {
          cancel.disabled = true;
          const result = await postJson(teamPath(`/tasks/${encodeURIComponent(task.id)}/cancel`), {});
          if (responseNeedsLogin(result)) return;
          if (result.status !== 200 && result.status !== 202) {
            showTaskError(result.body, "Task cancellation failed.");
          }
          await loadTeamResources();
        });
        row.append(cancel);
      }
      row.append(detail);
      taskList.appendChild(row);
    }
  }

  function renderTaskPagination(total, count) {
    pagination.hidden = total === 0;
    previousPage.disabled = taskOffset === 0;
    nextPage.disabled = taskOffset + count >= total;
    const first = total === 0 ? 0 : taskOffset + 1;
    pageStatus.textContent = `${first}–${taskOffset + count} of ${total}`;
  }

  function renderIamPagination(total, count) {
    iamPagination.hidden = total <= iamPageSize;
    iamPreviousPage.disabled = iamAccountOffset === 0;
    iamNextPage.disabled = iamAccountOffset + count >= total;
    const first = total === 0 ? 0 : iamAccountOffset + 1;
    iamPageStatus.textContent = `${first}–${iamAccountOffset + count} of ${total}`;
  }

  async function loadIamAccounts(providedContext = null) {
    const context = providedContext || selectedContext();
    if (!context.teamId || !contextIsCurrent(context)) return;
    const loadVersion = ++iamLoadVersion;
    iamLoading.hidden = false;
    iamEmpty.hidden = true;
    iamError.hidden = true;
    iamPagination.hidden = true;
    iamList.replaceChildren();
    let accountResult;
    try {
      accountResult = await api(
        teamPathFor(
          context.teamId,
          `/iam-accounts?limit=${iamPageSize}&offset=${iamAccountOffset}`,
        ),
      );
    } catch {
      if (!iamLoadIsCurrent(context, loadVersion)) return;
      iamLoading.hidden = true;
      showIamError(null, "IAM accounts could not be loaded. Check the connection and retry.");
      return;
    }
    if (!iamLoadIsCurrent(context, loadVersion)) return;
    if (responseNeedsLogin(accountResult)) return;
    if (accountResult.status !== 200) {
      iamLoading.hidden = true;
      showIamError(accountResult.body, "IAM accounts could not be loaded.");
      return;
    }

    const accountItems = accountResult.body.items;
    if (iamAccountOffset > 0 && accountResult.body.total > 0 && accountItems.length === 0) {
      iamAccountOffset =
        Math.floor((accountResult.body.total - 1) / iamPageSize) * iamPageSize;
      await loadIamAccounts(context);
      return;
    }
    if (accountResult.body.total === 0) iamAccountOffset = 0;
    const credentialResults = await Promise.all(
      accountItems.map(async (account) => {
        const offset = credentialOffsets.get(account.id) || 0;
        try {
          const result = await api(
            teamPathFor(context.teamId, `/iam-accounts/${encodeURIComponent(account.id)}/credentials?limit=${iamPageSize}&offset=${offset}`),
          );
          return { result, offset };
        } catch {
          return null;
        }
      }),
    );
    if (!iamLoadIsCurrent(context, loadVersion)) return;

    let credentialOffsetChanged = false;
    for (let index = 0; index < accountItems.length; index += 1) {
      const entry = credentialResults[index];
      if (
        entry &&
        entry.result.status === 200 &&
        entry.offset > 0 &&
        entry.result.body.total > 0 &&
        entry.result.body.items.length === 0
      ) {
        credentialOffsets.set(
          accountItems[index].id,
          Math.floor((entry.result.body.total - 1) / iamPageSize) * iamPageSize,
        );
        credentialOffsetChanged = true;
      }
    }
    if (credentialOffsetChanged) {
      await loadIamAccounts(context);
      return;
    }

    iamLoading.hidden = true;
    iamList.replaceChildren();
    let credentialListFailed = false;
    for (let index = 0; index < accountItems.length; index += 1) {
      const entry = credentialResults[index];
      const result = entry && entry.result;
      if (result && responseNeedsLogin(result)) return;
      if (!result || result.status !== 200) credentialListFailed = true;
      const credentialPage =
        result && result.status === 200
          ? { items: result.body.items, total: result.body.total, offset: entry.offset }
          : null;
      iamList.appendChild(iamAccountCard(accountItems[index], credentialPage, context));
    }
    iamEmpty.hidden = accountItems.length !== 0;
    renderIamPagination(accountResult.body.total, accountItems.length);
    if (credentialListFailed) {
      showIamError(null, "Some credential lists could not be loaded. Refresh before making changes.");
    }
  }

  async function loadTeamResources(providedContext = null) {
    const context = providedContext || selectedContext();
    if (!context.teamId || !contextIsCurrent(context)) return;
    taskLoading.hidden = false;
    taskError.hidden = true;
    let results;
    try {
      results = await Promise.all([
        api(teamPathFor(context.teamId, "/llm-endpoints?limit=100")),
        api(teamPathFor(context.teamId, "/sessions?limit=100")),
        api(
          teamPathFor(
            context.teamId,
            `/tasks?limit=${taskPageSize}&offset=${taskOffset}`,
          ),
        ),
      ]);
    } catch {
      if (!contextIsCurrent(context)) return;
      taskLoading.hidden = true;
      showTaskError(null, "Team tasks could not be loaded. Check the connection and retry.");
      return;
    }
    if (!contextIsCurrent(context)) return;
    const [endpointResult, sessionResult, taskResult] = results;
    taskLoading.hidden = true;
    if ([endpointResult, sessionResult, taskResult].some(responseNeedsLogin)) return;
    if (endpointResult.status !== 200 || sessionResult.status !== 200 || taskResult.status !== 200) {
      showTaskError(
        endpointResult.body || sessionResult.body || taskResult.body,
        "Team tasks could not be loaded.",
      );
      return;
    }
    if (taskOffset > 0 && taskResult.body.total > 0 && taskResult.body.items.length === 0) {
      taskOffset = Math.floor((taskResult.body.total - 1) / taskPageSize) * taskPageSize;
      await loadTeamResources(context);
      return;
    }
    endpoints = endpointResult.body.items.filter((item) => item.enabled);
    fillSelect(endpointSelect, endpoints, (item) => `${item.name} · ${item.provider}`);
    syncModels();
    fillSelect(sessionSelect, sessionResult.body.items, (item) => `${item.provider}/${item.model} · ${item.id}`);
    renderTasks(taskResult.body.items);
    renderTaskPagination(taskResult.body.total, taskResult.body.items.length);
  }

  function clearRuntimeData() {
    if (runtimePollTimer) {
      clearTimeout(runtimePollTimer);
      runtimePollTimer = null;
    }
    runtimeDefaultImageId = null;
    runtimeLoading.hidden = true;
    runtimeEmpty.hidden = true;
    runtimeSummary.hidden = true;
    runtimeUpgradePanel.hidden = true;
    runtimeProgress.hidden = true;
    runtimeError.hidden = true;
    runtimeError.textContent = "";
  }

  async function loadRuntimeCluster(context = selectedContext()) {
    if (runtimePollTimer) {
      clearTimeout(runtimePollTimer);
      runtimePollTimer = null;
    }
    runtimeLoading.hidden = false;
    runtimeError.hidden = true;
    runtimeEmpty.hidden = true;
    const [clusterResult, imagesResult, upgradeResult] = await Promise.all([
      api(teamPathFor(context.teamId, "/runtime-cluster")),
      api(teamPathFor(context.teamId, "/images?limit=100")),
      api(teamPathFor(context.teamId, "/upgrade")),
    ]);
    if (!contextIsCurrent(context)) return;
    runtimeLoading.hidden = true;
    if (responseNeedsLogin(clusterResult)) return;
    if (clusterResult.status === 404) {
      runtimeSummary.hidden = true;
      runtimeEmpty.hidden = false;
      return;
    }
    if (clusterResult.status !== 200) {
      runtimeSummary.hidden = true;
      runtimeError.textContent = errorText(
        clusterResult.body,
        "The runtime cluster could not be loaded.",
      );
      runtimeError.hidden = false;
      return;
    }
    const cluster = clusterResult.body;
    const images = imagesResult.status === 200 ? imagesResult.body.items : [];
    const imageById = new Map(images.map((item) => [item.id, item]));
    const currentImage = imageById.get(cluster.image_id);
    runtimeImage.textContent = currentImage ? currentImage.name : cluster.image_id;
    runtimeVersion.textContent = currentImage ? currentImage.podium_version : "unknown";
    runtimeState.textContent = cluster.state;
    runtimeInstances.textContent = `${cluster.replicas} (target ${cluster.desired_replicas})`;
    runtimeEmpty.hidden = true;
    runtimeSummary.hidden = false;

    const upgrade = upgradeResult.status === 200 ? upgradeResult.body : null;
    const active = upgrade && (upgrade.state === "draining" || upgrade.state === "replacing");
    const failed = upgrade && upgrade.state === "failed" && upgrade.error;
    runtimeDefaultImageId = cluster.default_image_id || null;
    const defaultImage = runtimeDefaultImageId
      ? imageById.get(runtimeDefaultImageId)
      : null;
    if (active) {
      runtimeUpgradePanel.hidden = true;
      runtimeProgress.textContent =
        `Upgrade in progress: ${upgrade.state} instance ` +
        `${Math.min(upgrade.current_ordinal + 1, cluster.replicas)} of ${cluster.replicas}.`;
      runtimeProgress.hidden = false;
      runtimePollTimer = setTimeout(() => loadRuntimeCluster(context), 5000);
      return;
    }
    runtimeProgress.hidden = true;
    if (failed) {
      runtimeError.textContent = `upgrade · ${upgrade.error.message || upgrade.error.code}`;
      runtimeError.hidden = false;
    }
    if (defaultImage && runtimeDefaultImageId !== cluster.image_id) {
      runtimeUpgradeHint.textContent =
        `A new default image (${defaultImage.name}, podium ` +
        `${defaultImage.podium_version}) is available. The cluster keeps running ` +
        "while each instance is replaced one at a time.";
      runtimeUpgradePanel.hidden = false;
    } else {
      runtimeUpgradePanel.hidden = true;
    }
  }

  function clearTeamData({ clearToken = true } = {}) {
    iamLoadVersion += 1;
    if (clearToken) clearIssuedToken();
    clearIamFeedback();
    iamList.replaceChildren();
    iamEmpty.hidden = true;
    iamPagination.hidden = true;
    taskList.replaceChildren();
    pagination.hidden = true;
    taskError.hidden = true;
    endpoints = [];
    fillSelect(endpointSelect, [], (item) => item.id);
    fillSelect(modelSelect, [], (item) => item.id);
    fillSelect(sessionSelect, [], (item) => item.id);
    clearRuntimeData();
  }

  async function loadSelectedTeam({ clearToken = true, resetPagination = true } = {}) {
    selectionVersion += 1;
    if (resetPagination) {
      taskOffset = 0;
      iamAccountOffset = 0;
      credentialOffsets.clear();
    }
    clearTeamData({ clearToken });
    const context = selectedContext();
    await Promise.allSettled([
      loadIamAccounts(context),
      loadTeamResources(context),
      loadRuntimeCluster(context),
    ]);
  }

  async function loadTeams(preferredId = null) {
    if (credentialRequestPending) return;
    teamLoading.hidden = false;
    teamError.hidden = true;
    let result;
    try {
      result = await api(`${prefix}/teams?limit=100`);
    } catch {
      teamLoading.hidden = true;
      teamError.textContent =
        "network · Teams could not be loaded. Check the connection and retry.";
      teamError.hidden = false;
      return;
    }
    teamLoading.hidden = true;
    if (result.status === 401) {
      goToLogin();
      return;
    }
    if (result.status !== 200) {
      teamError.textContent = errorText(result.body, "Teams could not be loaded.");
      teamError.hidden = false;
      return;
    }
    const currentId = teamSelect.value;
    const selectedId = preferredId || currentId;
    const keptSelection = result.body.items.some((item) => item.id === selectedId);
    teamsById = new Map(result.body.items.map((item) => [item.id, item]));
    fillSelect(teamSelect, result.body.items, (item) => item.name);
    if (keptSelection) teamSelect.value = selectedId;
    syncTeamManagement();
    const hasTeam = result.body.items.length !== 0;
    teamEmpty.hidden = hasTeam;
    teamContent.hidden = !hasTeam;
    if (hasTeam) {
      await loadSelectedTeam({
        clearToken: !keptSelection || selectedId !== currentId,
        resetPagination: !keptSelection || selectedId !== currentId,
      });
    }
    else {
      selectionVersion += 1;
      clearTeamData();
    }
  }

  endpointSelect.addEventListener("change", syncModels);
  teamSelect.addEventListener("change", async () => {
    if (credentialRequestPending) return;
    syncTeamManagement();
    await loadSelectedTeam();
  });
  teamRefresh.addEventListener("click", () => loadTeams());
  teamCreateForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    teamCreateButton.disabled = true;
    teamError.hidden = true;
    try {
      const result = await postJson(`${prefix}/teams`, { name: teamCreateName.value });
      if (result.status === 401) {
        goToLogin();
        return;
      }
      if (result.status !== 201) {
        teamError.textContent = errorText(result.body, "Team could not be created.");
        teamError.hidden = false;
        return;
      }
      teamCreateName.value = "";
      await loadTeams(result.body.id);
    } catch {
      teamError.textContent = "network · Team creation could not be confirmed. Refresh before retrying.";
      teamError.hidden = false;
    } finally {
      teamCreateButton.disabled = false;
    }
  });
  teamRenameForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const teamId = teamSelect.value;
    teamRenameButton.disabled = true;
    teamError.hidden = true;
    try {
      const result = await api(teamPathFor(teamId, ""), {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: teamRenameName.value }),
      });
      if (result.status === 401) {
        goToLogin();
        return;
      }
      if (result.status !== 200) {
        teamError.textContent = errorText(result.body, "Team name could not be changed.");
        teamError.hidden = false;
        return;
      }
      await loadTeams(teamId);
    } catch {
      teamError.textContent = "network · Team rename could not be confirmed. Refresh before retrying.";
      teamError.hidden = false;
    } finally {
      teamRenameButton.disabled = false;
    }
  });
  iamRefresh.addEventListener("click", () => loadIamAccounts());
  iamPreviousPage.addEventListener("click", async () => {
    iamAccountOffset = Math.max(0, iamAccountOffset - iamPageSize);
    await loadIamAccounts();
  });
  iamNextPage.addEventListener("click", async () => {
    iamAccountOffset += iamPageSize;
    await loadIamAccounts();
  });
  document.getElementById("team-tasks-refresh").addEventListener("click", loadTeamResources);
  runtimeRefresh.addEventListener("click", () => loadRuntimeCluster());
  runtimeUpgradeButton.addEventListener("click", async () => {
    const context = selectedContext();
    const imageId = runtimeDefaultImageId;
    if (!imageId) return;
    runtimeUpgradeButton.disabled = true;
    runtimeError.hidden = true;
    const requestKey = requestKeyFor(upgradeRequest, {
      team_id: context.teamId,
      image_id: imageId,
    });
    try {
      const result = await api(teamPathFor(context.teamId, "/upgrade"), {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": requestKey },
        body: JSON.stringify({ image_id: imageId }),
      });
      if (!contextIsCurrent(context) || responseNeedsLogin(result)) return;
      if (result.status !== 200 && result.status !== 202) {
        runtimeError.textContent = errorText(result.body, "The upgrade could not be started.");
        runtimeError.hidden = false;
      } else {
        clearRequestKey(upgradeRequest);
        runtimeUpgradePanel.hidden = true;
      }
      await loadRuntimeCluster(context);
    } catch {
      if (contextIsCurrent(context)) {
        runtimeError.textContent =
          "network · the upgrade request could not be confirmed. Refresh before retrying.";
        runtimeError.hidden = false;
      }
    } finally {
      runtimeUpgradeButton.disabled = false;
    }
  });
  previousPage.addEventListener("click", async () => {
    taskOffset = Math.max(0, taskOffset - taskPageSize);
    await loadTeamResources();
  });
  nextPage.addEventListener("click", async () => {
    taskOffset += taskPageSize;
    await loadTeamResources();
  });

  tokenDismiss.addEventListener("click", () => {
    clearIssuedToken();
    showIamMessage("The one-time Token was cleared from this page.");
  });
  tokenCopy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(tokenValue.textContent);
      showIamMessage("Token copied.");
    } catch {
      showIamError(null, "The Token could not be copied. Select the text and copy it manually.");
    }
  });

  iamCreateForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const context = selectedContext();
    const permissions = selectedPermissions(iamCreatePermissions);
    if (permissions.length === 0) {
      showIamError(null, "Select at least one permission.");
      return;
    }
    iamCreateButton.disabled = true;
    clearIamFeedback();
    try {
      const result = await postJson(
        teamPathFor(context.teamId, "/iam-accounts"),
        { name: iamName.value, permissions },
      );
      if (!contextIsCurrent(context)) return;
      if (responseNeedsLogin(result)) return;
      if (result.status !== 201) {
        iamCreateButton.disabled = false;
        showIamError(result.body, "The IAM account was not created.");
        return;
      }
      iamName.value = "";
      for (const input of iamCreatePermissions.querySelectorAll('input[name="permissions"]')) {
        input.checked = false;
      }
      iamCreateButton.disabled = false;
      iamAccountOffset = 0;
      showIamMessage("IAM account created. Issue a credential when the account is ready.");
      await loadIamAccounts(context);
    } catch {
      if (!contextIsCurrent(context)) return;
      showIamError(null, "Account creation could not be confirmed. Refresh before retrying.");
    } finally {
      iamCreateButton.disabled = false;
    }
  });

  document.getElementById("team-session-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const context = selectedContext();
    const text = document.getElementById("team-first-task").value;
    const payload = {
      llm_endpoint_id: endpointSelect.value,
      model: modelSelect.value,
      first_task: { text },
    };
    const requestKey = requestKeyFor(sessionRequest, {
      team_id: teamSelect.value,
      ...payload,
    });
    try {
      const result = await api(teamPathFor(context.teamId, "/sessions"), {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": requestKey },
        body: JSON.stringify(payload),
      });
      if (!contextIsCurrent(context) || responseNeedsLogin(result)) return;
      if (result.status !== 202) showTaskError(result.body, "Session creation failed.");
      else {
        clearRequestKey(sessionRequest);
        document.getElementById("team-first-task").value = "";
        taskOffset = 0;
      }
      await loadTeamResources(context);
    } catch {
      if (contextIsCurrent(context)) {
        showTaskError(null, "Session creation could not be confirmed. Refresh before retrying.");
      }
    }
  });
  document.getElementById("team-followup-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const context = selectedContext();
    const text = document.getElementById("team-followup-task").value;
    const sessionId = sessionSelect.value;
    const payload = { text };
    const requestKey = requestKeyFor(followupRequest, {
      team_id: teamSelect.value,
      session_id: sessionId,
      ...payload,
    });
    try {
      const result = await api(
        teamPathFor(
          context.teamId,
          `/sessions/${encodeURIComponent(sessionId)}/tasks`,
        ),
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "Idempotency-Key": requestKey },
          body: JSON.stringify(payload),
        },
      );
      if (!contextIsCurrent(context) || responseNeedsLogin(result)) return;
      if (result.status !== 202) showTaskError(result.body, "Task submission failed.");
      else {
        clearRequestKey(followupRequest);
        document.getElementById("team-followup-task").value = "";
        taskOffset = 0;
      }
      await loadTeamResources(context);
    } catch {
      if (contextIsCurrent(context)) {
        showTaskError(null, "Task submission could not be confirmed. Refresh before retrying.");
      }
    }
  });

  await loadTeams();
}

/* ---- device authorization (S4.4) ---- */

async function initActivatePage() {
  const accountEmail = document.getElementById("account-email");
  const deviceName = document.getElementById("device-name");
  const userCodeValue = document.getElementById("user-code");
  const deviceError = document.getElementById("device-error");
  const buttons = document.getElementById("approve-buttons");
  const success = document.getElementById("approve-success");
  const approve = document.getElementById("approve");

  const cancelPage = () => {
    // Just close; podium gives up when its poll deadline passes.
    window.close();
    window.location.assign("/");
  };
  // Delegation on the container: the error states swap the buttons for clones
  // (approve removed, Cancel kept), and the clones must stay clickable (S4.4).
  buttons.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("#cancel")) cancelPage();
  });

  const userCode = new URLSearchParams(window.location.search).get("code");
  const showFatal = (message) => {
    accountEmail.textContent = "—";
    deviceName.textContent = "—";
    userCodeValue.textContent = "—";
    deviceError.textContent = message;
    deviceError.hidden = false;
    buttons.replaceChildren(document.getElementById("cancel").cloneNode(true));
  };

  if (!userCode) {
    showFatal("bad_request · the confirmation link is missing its code parameter");
    return;
  }

  // Not signed in -> login first, back to this page afterwards (navigation.md S4.4).
  const me = await api("/api/conductor/me");
  if (me.status !== 200) {
    goToLogin();
    return;
  }
  accountEmail.textContent = me.body.user.email;
  userCodeValue.textContent = userCode;

  const info = await api(`/api/conductor/device-codes/${encodeURIComponent(userCode)}`);
  if (info.status === 401) {
    // The session expired between the page load and this call (S4.4): login
    // first, back to this confirmation afterwards.
    goToLogin();
    return;
  }
  if (info.status !== 200) {
    const suffix = info.status === 429 ? ` (retry in ${retryAfterSeconds(info.headers)}s)` : "";
    showFatal(errorText(info.body, "this confirmation link is not usable") + suffix);
    return;
  }
  deviceName.textContent = info.body.device_name;

  approve.addEventListener("click", async () => {
    approve.disabled = true;
    try {
      const { status, body, headers } = await postJson("/api/conductor/device-codes/approve", {
        user_code: userCode,
      });
      if (status === 204) {
        success.textContent = "Podium can now finish signing in. You can close this page.";
        success.hidden = false;
        buttons.hidden = true;
        return;
      }
      if (status === 401) {
        // Session gone while the page was open (S4.4): login and come back.
        goToLogin();
        return;
      }
      approve.disabled = false;
      if (status === 409 || status === 404 || status === 400) {
        // used / expired / malformed: only Cancel remains (design-spec S4.4)
        buttons.replaceChildren(document.getElementById("cancel").cloneNode(true));
      }
      const suffix = status === 429 ? ` (retry in ${retryAfterSeconds(headers)}s)` : "";
      deviceError.textContent = errorText(body, "the device could not be authorized") + suffix;
      deviceError.hidden = false;
    } catch {
      // No answer at all: keep the retry possible on this page.
      approve.disabled = false;
      deviceError.textContent =
        "network · the request could not be sent, check the connection and try again";
      deviceError.hidden = false;
    }
  });
}

/* ---- page dispatch ---- */

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;
  if (page === "home") initHomePage();
  if (page === "login") {
    initExternalAuth();
    initAuthForm("login");
  }
  if (page === "register") initAuthForm("register");
  if (page === "app-login") initAppLogin();
  if (page === "services") {
    initServicesPage();
    initTeamTasks();
  }
  if (page === "activate") initActivatePage();
});
