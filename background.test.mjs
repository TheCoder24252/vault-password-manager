import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { webcrypto } from "node:crypto";
import vm from "node:vm";

const source = await readFile(new URL("./background.js", import.meta.url), "utf8");

function createBackground() {
  let messageListener;
  const session = {};
  const local = {};
  const openedTabs = [];
  const installedListeners = [];
  const idleListeners = [];
  const runtimeMessages = [];
  let detectionInterval = null;
  const testConsole = { error() {} };
  const chrome = {
    runtime: {
      getURL(path) {
        return `chrome-extension://test-id/${path}`;
      },
      onMessage: {
        addListener(listener) {
          messageListener = listener;
        },
      },
      onInstalled: {
        addListener(listener) {
          installedListeners.push(listener);
        },
      },
      sendMessage(message) {
        runtimeMessages.push(message);
        return Promise.resolve();
      },
    },
    storage: {
      local: {
        async get(key) {
          return { [key]: local[key] };
        },
      },
      session: {
        async get(key) {
          return { [key]: session[key] || [] };
        },
        async set(value) {
          Object.assign(session, value);
        },
      },
    },
    tabs: {
      async create(tab) {
        openedTabs.push(tab);
      },
    },
    idle: {
      setDetectionInterval(seconds) {
        detectionInterval = seconds;
      },
      onStateChanged: {
        addListener(listener) {
          idleListeners.push(listener);
        },
      },
    },
  };
  vm.runInNewContext(source, { chrome, crypto: webcrypto, console: testConsole, URL });
  return {
    session,
    local,
    openedTabs,
    runtimeMessages,
    detectionInterval: () => detectionInterval,
    idleState(state) {
      for (const listener of idleListeners) listener(state);
    },
    install(reason) {
      for (const listener of installedListeners) listener({ reason });
    },
    submit(message, sender = { url: "https://www.example.com/login", tab: { id: 1 } }) {
      return new Promise((resolve) => {
        messageListener(message, sender, resolve);
      });
    },
  };
}

test("broadcasts an auto-lock after five minutes of system inactivity", () => {
  const background = createBackground();
  assert.equal(background.detectionInterval(), 300);
  background.idleState("active");
  assert.equal(background.runtimeMessages.length, 0);

  background.idleState("idle");
  assert.equal(background.runtimeMessages.length, 1);
  assert.equal(background.runtimeMessages[0].type, "idle-lock");
});

test("returns an overlay URL with the source tab and requested flow", async () => {
  const background = createBackground();
  const response = await background.submit(
    { type: "open-vault-page", flow: "check-login" },
    { url: "https://example.com/login", tab: { id: 42 } },
  );

  assert.equal(response.ok, true);
  const openedUrl = new URL(response.url);
  assert.equal(openedUrl.protocol, "chrome-extension:");
  assert.equal(openedUrl.hostname, "test-id");
  assert.equal(openedUrl.pathname, "/popup.html");
  assert.equal(openedUrl.searchParams.get("targetTab"), "42");
  assert.equal(openedUrl.searchParams.get("flow"), "check-login");
  assert.equal(background.openedTabs.length, 0);
});

test("allows the dedicated password-generation flow", async () => {
  const background = createBackground();
  const response = await background.submit(
    { type: "open-vault-page", flow: "generate-password" },
    { url: "https://example.com/signup", tab: { id: 8 } },
  );

  assert.equal(response.ok, true);
  assert.equal(new URL(response.url).searchParams.get("flow"), "generate-password");
});

test("queues submitted credentials using only their website origin", async () => {
  const background = createBackground();
  const response = await background.submit({
    type: "submitted-login",
    username: "person@example.com",
    password: "example-password",
  });

  assert.equal(response.ok, true);
  assert.equal(background.session.pendingCredentials.length, 1);
  assert.equal(background.session.pendingCredentials[0].url, "https://example.com");
  assert.equal(background.session.pendingCredentials[0].username, "person@example.com");
  assert.equal(background.session.pendingCredentials[0].password, "example-password");
});

test("does not queue or prompt for a login when the website is already saved", async () => {
  const background = createBackground();
  background.local.websiteUrlIndex = ["https://github.com"];
  const response = await background.submit({
    type: "submitted-login",
    username: "person@example.com",
    password: "example-password",
  }, { url: "https://github.com/login", tab: { id: 1 } });

  assert.equal(response.alreadySaved, true);
  assert.equal(background.session.pendingCredentials, undefined);
});

test("opens the centered vault page in a tab only after first installation", () => {
  const background = createBackground();
  background.install("update");
  assert.equal(background.openedTabs.length, 0);

  background.install("install");
  assert.equal(background.openedTabs.length, 1);
  assert.equal(background.openedTabs[0].url, "chrome-extension://test-id/popup.html?standalone=1");
});

test("reports only whether the source tab has a pending login", async () => {
  const background = createBackground();
  await background.submit({
    type: "submitted-login",
    username: "person@example.com",
    password: "example-password",
  });

  const response = await background.submit(
    { type: "has-pending-login" },
    { url: "https://example.com/next", tab: { id: 1 } },
  );
  assert.equal(response.pending, true);
  assert.equal("password" in response, false);

  const otherTabResponse = await background.submit(
    { type: "has-pending-login" },
    { url: "https://example.com/next", tab: { id: 2 } },
  );
  assert.equal(otherTabResponse.pending, false);
});

test("clears pending credentials when their website is now in the saved-site index", async () => {
  const background = createBackground();
  await background.submit({
    type: "submitted-login",
    username: "person@example.com",
    password: "example-password",
  });
  background.local.websiteUrlIndex = ["https://example.com"];

  const response = await background.submit(
    { type: "has-pending-login" },
    { url: "https://example.com/login", tab: { id: 1 } },
  );
  assert.equal(response.pending, false);
  assert.equal(background.session.pendingCredentials.length, 0);
});

test("rejects logins submitted from non-web pages", async () => {
  const background = createBackground();
  const response = await background.submit(
    { type: "submitted-login", username: "", password: "example-password" },
    { url: "chrome://settings", tab: { id: 1 } },
  );

  assert.equal(response.ok, false);
  assert.equal(background.session.pendingCredentials, undefined);
});

test("keeps only the ten most recent detected logins", async () => {
  const background = createBackground();
  for (let index = 0; index < 11; index += 1) {
    await background.submit({
      type: "submitted-login",
      username: `person${index}@example.com`,
      password: `password-${index}`,
    });
  }

  assert.equal(background.session.pendingCredentials.length, 10);
  assert.equal(background.session.pendingCredentials[0].username, "person1@example.com");
  assert.equal(background.session.pendingCredentials.at(-1).username, "person10@example.com");
});
