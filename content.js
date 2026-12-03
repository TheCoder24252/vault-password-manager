function isVisibleInput(input) {
  return !input.disabled && !input.readOnly && input.type !== "hidden" && input.getClientRects().length > 0;
}

function findUsernameInput(form, passwordInput) {
  const inputs = [...form.querySelectorAll("input")].filter(
    (input) => input !== passwordInput && isVisibleInput(input),
  );
  const username = inputs.find((input) => input.autocomplete.toLowerCase() === "username");
  if (username) return username;

  const email = inputs.find((input) => input.type === "email");
  if (email) return email;

  const named = inputs.find((input) =>
    /user|email|login|account/i.test(
      `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute("aria-label") || ""}`,
    ),
  );
  if (named) return named;
  return inputs.find((input) => ["text", "search", "tel"].includes(input.type)) || null;
}

function getVisiblePasswordInputs(form) {
  return [...form.querySelectorAll('input[type="password"]')].filter(isVisibleInput);
}

function isAccountCreationForm(form) {
  const passwordInputs = getVisiblePasswordInputs(form);
  if (passwordInputs.some((input) => input.autocomplete.toLowerCase() === "new-password")) return true;
  if (passwordInputs.length > 1) return true;

  const submitText = [...form.querySelectorAll('button:not([type]), button[type="submit"], input[type="submit"]')]
    .map((input) => input.value || input.textContent || "")
    .join(" ");
  const formIdentity = `${form.id} ${form.getAttribute("aria-label") || ""} ${form.getAttribute("name") || ""}`;
  return /\b(sign.?up|register|create(?:\s+\w+){0,2}\s+account|join)\b/i.test(`${submitText} ${formIdentity}`);
}

function findAccountCreationForm() {
  return [...document.querySelectorAll("form")].find(isAccountCreationForm) || null;
}

function setInputValue(input, value) {
  const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value");
  if (descriptor?.set) descriptor.set.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

let promptHost = null;
let promptMode = null;
let promptDismissed = false;
let overlayHost = null;
let savedWebsiteUrls = [];

function closeVaultOverlay() {
  overlayHost?.remove();
  overlayHost = null;
  promptDismissed = true;
}

function showVaultOverlay(url) {
  overlayHost?.remove();
  overlayHost = null;
  promptDismissed = true;
  promptHost?.remove();
  promptHost = null;
  promptMode = null;

  const host = document.createElement("div");
  host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647;";
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    .backdrop { position:fixed; inset:0; display:grid; place-items:center; padding:12px; background:#10182799; }
    .panel { display:flex; flex-direction:column; width:min(408px,100%); height:min(700px,100%); overflow:hidden; border:1px solid #dce5f0; border-radius:20px; background:#fff; box-shadow:0 20px 70px #0005; }
    .toolbar { display:flex; flex:0 0 36px; align-items:center; justify-content:space-between; padding:0 12px; background:#f7f9fc; color:#1e2b43; font:600 12px system-ui,sans-serif; }
    .close { width:26px; height:26px; border:0; border-radius:8px; background:transparent; color:#53617a; font:20px/1 system-ui,sans-serif; cursor:pointer; }
    .close:hover { background:#e9eef6; }
    iframe { flex:1; width:100%; min-height:0; border:0; background:#f3f7fc; }
    @media(max-height:500px) { .panel { height:100%; } }
  `;
  const backdrop = document.createElement("div");
  backdrop.className = "backdrop";
  backdrop.addEventListener("click", (event) => {
    if (event.target === backdrop) closeVaultOverlay();
  });
  const panel = document.createElement("section");
  panel.className = "panel";
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-label", "Vault password manager");
  const toolbar = document.createElement("div");
  toolbar.className = "toolbar";
  const title = document.createElement("span");
  title.textContent = "Vault";
  const closeButton = document.createElement("button");
  closeButton.className = "close";
  closeButton.type = "button";
  closeButton.setAttribute("aria-label", "Close Vault");
  closeButton.textContent = "×";
  closeButton.addEventListener("click", closeVaultOverlay);
  toolbar.append(title, closeButton);
  const frame = document.createElement("iframe");
  frame.title = "Vault";
  frame.src = url;
  panel.append(toolbar, frame);
  backdrop.append(panel);
  shadow.append(style, backdrop);
  document.documentElement.append(host);
  overlayHost = host;
}

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && overlayHost) closeVaultOverlay();
});

function showVaultPrompt(mode) {
  if ((mode === "check-login" || mode === "generate-password") && promptDismissed) return;
  if (mode === "check-login" && promptMode === "save-login") return;
  if (mode === "save-login") promptDismissed = false;
  if (promptHost?.isConnected && promptMode === mode) return;
  promptMode = mode;
  promptHost?.remove();

  const host = document.createElement("div");
  host.style.cssText = "all:initial;position:fixed;z-index:2147483647;right:16px;bottom:16px;";
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    section { width: 290px; padding: 14px; border: 1px solid #dce5f0; border-radius: 14px; background: #fff; color: #1e2b43; box-shadow: 0 8px 32px #0003; font: 13px/1.45 system-ui, sans-serif; }
    p { margin: 0 0 10px; }
    button { border: 0; border-radius: 9px; padding: 9px 12px; background: #1e2b43; color: #fff; font: 700 12px system-ui, sans-serif; cursor: pointer; }
    button:disabled { opacity: .65; cursor: wait; }
    .dismiss { float: right; padding: 2px 6px; background: transparent; color: #53617a; font-size: 16px; }
    .error { margin-top: 8px; color: #bd4756; font-size: 11px; }
  `;
  const section = document.createElement("section");
  section.setAttribute("role", "status");
  const dismiss = document.createElement("button");
  dismiss.className = "dismiss";
  dismiss.type = "button";
  dismiss.setAttribute("aria-label", "Dismiss Vault prompt");
  dismiss.textContent = "×";
  dismiss.addEventListener("click", () => {
    host.remove();
    promptHost = null;
    promptMode = null;
    promptDismissed = true;
  });
  const text = document.createElement("p");
  text.textContent = mode === "save-login"
    ? "Form submitted. Unlock Vault to review and save these account details."
    : mode === "generate-password"
      ? "Creating an account? Unlock Vault to generate and fill a strong password, then review and save the account details."
      : "Vault has a saved entry for this website. Unlock to view or autofill it.";
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = mode === "save-login"
    ? "Review save"
    : mode === "generate-password"
      ? "Generate strong password"
      : "Unlock to autofill";
  const error = document.createElement("p");
  error.className = "error";
  error.hidden = true;
  button.addEventListener("click", async () => {
    button.disabled = true;
    error.hidden = true;
    try {
      const result = await chrome.runtime.sendMessage({ type: "open-vault-page", flow: mode });
      if (!result?.ok || !result.url) throw new Error("Could not open Vault.");
      showVaultOverlay(result.url);
    } catch (reason) {
      error.textContent = reason.message || "Could not open Vault. Try again.";
      error.hidden = false;
      button.disabled = false;
    }
  });
  section.append(dismiss, text, button, error);
  shadow.append(style, section);
  document.documentElement.append(host);
  promptHost = host;
}

function getWebsiteUrlScope(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.hostname = url.hostname.toLowerCase().replace(/^www\./, "");
    return url.origin;
  } catch {
    return null;
  }
}

function isSavedWebsiteUrl(currentUrl) {
  return savedWebsiteUrls.some((savedUrl) => matchesWebsiteUrl(savedUrl, currentUrl));
}

function matchesWebsiteUrl(savedUrl, currentUrl) {
  const saved = getWebsiteUrlScope(savedUrl);
  const current = getWebsiteUrlScope(currentUrl);
  return Boolean(saved && current && saved === current);
}

function hasVisibleLoginField() {
  return !findAccountCreationForm() &&
    isSavedWebsiteUrl(window.location.href) &&
    [...document.querySelectorAll("input")].some((input) => {
      if (!isVisibleInput(input)) return false;
      if (input.type === "password" || input.autocomplete.toLowerCase() === "username") return true;
      return /user|email|login|account/i.test(
        `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute("aria-label") || ""}`,
      );
    });
}

function refreshSavedWebsiteUrls(value) {
  savedWebsiteUrls = Array.isArray(value)
    ? value.filter((url) => typeof url === "string")
    : [];
  refreshLoginPrompt();
}

function refreshLoginPrompt() {
  if (promptMode === "save-login" && isSavedWebsiteUrl(window.location.href)) {
    promptHost?.remove();
    promptHost = null;
    promptMode = null;
  } else if (findAccountCreationForm()) {
    showVaultPrompt("generate-password");
  } else if (hasVisibleLoginField()) {
    showVaultPrompt("check-login");
  } else if (promptMode === "check-login" || promptMode === "generate-password") {
    promptHost?.remove();
    promptHost = null;
    promptMode = null;
  }
}

chrome.storage.local.get("websiteUrlIndex")
  .then((result) => refreshSavedWebsiteUrls(result.websiteUrlIndex))
  .catch((error) => console.error("Vault could not load its saved website index.", error));
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "local" && changes.websiteUrlIndex) {
    refreshSavedWebsiteUrls(changes.websiteUrlIndex.newValue);
  }
});

const loginFieldObserver = new MutationObserver(refreshLoginPrompt);
loginFieldObserver.observe(document.documentElement, {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ["type", "hidden", "disabled", "autocomplete", "name", "id", "placeholder", "aria-label"],
});
window.addEventListener("popstate", refreshLoginPrompt);
window.addEventListener("hashchange", refreshLoginPrompt);

chrome.runtime.sendMessage({ type: "has-pending-login" })
  .then((result) => {
    if (result?.pending) showVaultPrompt("save-login");
  })
  .catch((error) => {
    console.error("Vault could not check for a pending login.", error);
  });

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const passwordInput = getVisiblePasswordInputs(form)[0];
  if (!passwordInput || !passwordInput.value) return;

  const usernameInput = findUsernameInput(form, passwordInput);
  chrome.runtime.sendMessage({
    type: "submitted-login",
    username: usernameInput?.value || "",
    password: passwordInput.value,
  }).then((result) => {
    if (!result?.ok) {
      console.error("Vault could not queue the submitted login for review.");
      return;
    }
    if (result.alreadySaved) {
      promptHost?.remove();
      promptHost = null;
      promptMode = null;
      return;
    }
    showVaultPrompt("save-login");
  }).catch((error) => {
    console.error("Vault could not queue the submitted login for review.", error);
  });
}, true);

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "close-vault-overlay") {
    closeVaultOverlay();
    sendResponse({ ok: true });
    return false;
  }
  if (message?.type === "get-page-url") {
    sendResponse({ url: window.location.href });
    return false;
  }
  if (message?.type === "get-signup-details") {
    const form = findAccountCreationForm();
    const passwordInput = form && getVisiblePasswordInputs(form)[0];
    if (!form || !passwordInput) {
      sendResponse({ ok: false, error: "No account creation form was found on this page." });
      return false;
    }
    sendResponse({
      ok: true,
      url: window.location.href,
      username: findUsernameInput(form, passwordInput)?.value || "",
    });
    return false;
  }
  if (message?.type === "fill-generated-password") {
    if (typeof message.password !== "string" || message.password.length < 12 || message.password.length > 128) {
      sendResponse({ ok: false, error: "The generated password was invalid." });
      return false;
    }
    const form = findAccountCreationForm();
    const passwordInputs = form ? getVisiblePasswordInputs(form) : [];
    if (!passwordInputs.length) {
      sendResponse({ ok: false, error: "No account creation password field was found." });
      return false;
    }
    passwordInputs.forEach((input) => setInputValue(input, message.password));
    sendResponse({ ok: true });
    return false;
  }
  if (message?.type !== "fill-credentials") return false;
  try {
    const record = message.record;
    if (!matchesWebsiteUrl(record.url, window.location.href)) {
      sendResponse({ ok: false, error: "This saved login is for a different website." });
      return false;
    }

    let filled = 0;
    const passwordInput = [...document.querySelectorAll('input[type="password"]')].find(isVisibleInput);
    if (passwordInput && record.password) {
      setInputValue(passwordInput, record.password);
      filled += 1;
    }

    const usernameForm = passwordInput?.form || document;
    const usernameInput = passwordInput
      ? findUsernameInput(usernameForm, passwordInput)
      : [...document.querySelectorAll("input")].find((input) =>
          isVisibleInput(input) &&
          (input.autocomplete.toLowerCase() === "username" || input.type === "email"),
        );
    if (usernameInput && record.username) {
      setInputValue(usernameInput, record.username);
      filled += 1;
    }

    const otpInput = [...document.querySelectorAll("input")].find((input) =>
      isVisibleInput(input) &&
      (
        input.autocomplete.toLowerCase() === "one-time-code" ||
        /otp|totp|token|verification|authenticator|2fa/i.test(
          `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute("aria-label") || ""}`,
        )
      ),
    );
    if (otpInput && record.totpCode) {
      setInputValue(otpInput, record.totpCode);
      filled += 1;
    }

    sendResponse({
      ok: filled > 0,
      message: filled > 0
        ? "Matching login fields filled. Check them before submitting."
        : "No matching login or authenticator fields were found.",
      error: filled > 0 ? "" : "No matching login or authenticator fields were found.",
    });
  } catch (error) {
    console.error("Could not fill the page fields.", error);
    sendResponse({ ok: false, error: "Could not fill the fields on this page." });
  }
  return false;
});
