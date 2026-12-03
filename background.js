const PENDING_CREDENTIALS_KEY = "pendingCredentials";
const WEBSITE_URL_INDEX_KEY = "websiteUrlIndex";
const MAX_PENDING_CREDENTIALS = 10;
const AUTO_LOCK_IDLE_SECONDS = 5 * 60;

chrome.idle.setDetectionInterval(AUTO_LOCK_IDLE_SECONDS);
chrome.idle.onStateChanged.addListener((state) => {
  if (state === "active") return;
  chrome.runtime.sendMessage({ type: "idle-lock" })
    .catch((error) => console.error("Could not notify Vault to lock after inactivity.", error));
});

function getWebsiteOrigin(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.hostname = url.hostname.toLowerCase().replace(/^www\./, "");
    return url.origin;
  } catch {
    return null;
  }
}

async function getSavedWebsiteOrigins() {
  const result = await chrome.storage.local.get(WEBSITE_URL_INDEX_KEY);
  const urls = Array.isArray(result[WEBSITE_URL_INDEX_KEY])
    ? result[WEBSITE_URL_INDEX_KEY]
    : [];
  return new Set(urls.map(getWebsiteOrigin).filter(Boolean));
}

async function queueDetectedLogin(message, sender) {
  if (
    typeof message.username !== "string" ||
    message.username.length > 256 ||
    typeof message.password !== "string" ||
    message.password.length === 0 ||
    message.password.length > 4096 ||
    typeof sender.url !== "string" ||
    !sender.tab?.id
  ) {
    throw new Error("The submitted login details were invalid.");
  }

  const websiteOrigin = getWebsiteOrigin(sender.url);
  if (!websiteOrigin) {
    throw new Error("The submitted login came from an unsupported page.");
  }
  const savedWebsiteOrigins = await getSavedWebsiteOrigins();
  if (savedWebsiteOrigins.has(websiteOrigin)) {
    return { alreadySaved: true };
  }

  const result = await chrome.storage.session.get(PENDING_CREDENTIALS_KEY);
  const pending = result[PENDING_CREDENTIALS_KEY] || [];
  const duplicate = pending.find((item) =>
    item.tabId === sender.tab.id &&
    getWebsiteOrigin(item.url) === websiteOrigin &&
    item.username === message.username &&
    item.password === message.password,
  );
  if (duplicate) return { queued: true };

  pending.push({
    id: crypto.randomUUID(),
    url: websiteOrigin,
    tabId: sender.tab.id,
    username: message.username,
    password: message.password,
    capturedAt: Date.now(),
  });
  await chrome.storage.session.set({
    [PENDING_CREDENTIALS_KEY]: pending.slice(-MAX_PENDING_CREDENTIALS),
  });
  return { queued: true };
}

function getVaultPageUrl(message, sender) {
  if (!sender.tab?.id || !["check-login", "save-login", "generate-password"].includes(message.flow)) {
    throw new Error("The Vault page request was invalid.");
  }

  const url = new URL(chrome.runtime.getURL("popup.html"));
  url.searchParams.set("targetTab", String(sender.tab.id));
  url.searchParams.set("flow", message.flow);
  return url.href;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "has-pending-login") {
    Promise.all([
      chrome.storage.session.get(PENDING_CREDENTIALS_KEY),
      getSavedWebsiteOrigins(),
    ])
      .then(async ([result, savedWebsiteOrigins]) => {
        const pending = result[PENDING_CREDENTIALS_KEY] || [];
        const remaining = pending.filter((item) => !savedWebsiteOrigins.has(getWebsiteOrigin(item.url)));
        if (remaining.length !== pending.length) {
          await chrome.storage.session.set({ [PENDING_CREDENTIALS_KEY]: remaining });
        }
        sendResponse({ pending: remaining.some((item) => item.tabId === sender.tab?.id) });
      })
      .catch((error) => {
        console.error("Could not check for a pending login.", error);
        sendResponse({ pending: false, error: true });
      });
    return true;
  }
  if (message?.type === "open-vault-page") {
    Promise.resolve()
      .then(() => getVaultPageUrl(message, sender))
      .then((url) => sendResponse({ ok: true, url }))
      .catch((error) => {
        console.error("Could not create the Vault overlay URL.", error);
        sendResponse({ ok: false });
      });
    return true;
  }
  if (message?.type !== "submitted-login") return false;

  queueDetectedLogin(message, sender)
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((error) => {
      console.error("Could not queue submitted login details.", error);
      sendResponse({ ok: false });
    });
  return true;
});

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason !== "install") return;
  chrome.tabs.create({ url: `${chrome.runtime.getURL("popup.html")}?standalone=1` })
    .catch((error) => console.error("Could not open Vault after installation.", error));
});
