const STORAGE_KEY = "encryptedVault";
const WEBSITE_URL_INDEX_KEY = "websiteUrlIndex";
const PENDING_CREDENTIALS_KEY = "pendingCredentials";
const FORMAT_VERSION = 1;
const KDF_ITERATIONS = 600_000;
const VAULT_AAD = new TextEncoder().encode("little-vault:1");
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const VAULT_ARCHIVE_FILE = "vault.json";
const VAULT_ARCHIVE_FORMAT = "vault-backup";
const MAX_ARCHIVE_BYTES = 10 * 1024 * 1024;
const PASSWORD_CHARSETS = [
  "abcdefghijklmnopqrstuvwxyz",
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "0123456789",
  "!@#$%^&*()-_=+[]{};:,.?",
];

function secureRandomIndex(max) {
  const range = 0x1_0000_0000;
  const limit = Math.floor(range / max) * max;
  const value = new Uint32Array(1);
  do {
    crypto.getRandomValues(value);
  } while (value[0] >= limit);
  return value[0] % max;
}

export function generateStrongPassword(length = 20) {
  if (!Number.isInteger(length) || length < PASSWORD_CHARSETS.length || length > 128) {
    throw new Error("Password length must be between 4 and 128 characters.");
  }
  const allCharacters = PASSWORD_CHARSETS.join("");
  const characters = PASSWORD_CHARSETS.map((charset) => charset[secureRandomIndex(charset.length)]);
  while (characters.length < length) {
    characters.push(allCharacters[secureRandomIndex(allCharacters.length)]);
  }
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const swapIndex = secureRandomIndex(index + 1);
    [characters[index], characters[swapIndex]] = [characters[swapIndex], characters[index]];
  }
  return characters.join("");
}

export function decodeBase32(secret) {
  const normalized = secret.toUpperCase().replace(/[\s-]/g, "");
  const match = normalized.match(/^([A-Z2-7]+)(={0,6})$/);
  if (!match) {
    throw new Error("Enter a valid Base32 authenticator secret.");
  }

  const encoded = match[1];
  if (![0, 2, 4, 5, 7].includes(encoded.length % 8)) {
    throw new Error("Enter a valid Base32 authenticator secret.");
  }

  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const character of encoded) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }

  return new Uint8Array(bytes);
}

export async function generateTotp(secret, timeMs = Date.now()) {
  const keyBytes = decodeBase32(secret);
  const counter = BigInt(Math.floor(timeMs / 30_000));
  const counterBytes = new Uint8Array(8);
  let remainingCounter = counter;
  for (let index = counterBytes.length - 1; index >= 0; index -= 1) {
    counterBytes[index] = Number(remainingCounter & 0xffn);
    remainingCounter >>= 8n;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  return String(binary % 1_000_000).padStart(6, "0");
}

export function getRecordCounts(items) {
  return {
    accounts: items.length,
    base32Codes: items.filter((record) => record.totpSecret).length,
    passwords: items.filter((record) => record.password).length,
  };
}

export function findMatchingRecord(records, websiteUrl, username) {
  if (!username?.trim()) return null;
  return records.find((record) => {
    return record.username === username.trim() &&
      matchesWebsiteUrl(record.url, websiteUrl);
  }) || null;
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

export function matchesWebsiteUrl(savedUrl, currentUrl) {
  const saved = getWebsiteUrlScope(savedUrl);
  const current = getWebsiteUrlScope(currentUrl);
  return Boolean(saved && current && saved === current);
}

export function findRecordsForWebsite(records, websiteUrl) {
  return records.filter((record) => matchesWebsiteUrl(record.url, websiteUrl));
}

export function normalizeWebsiteUrl(value) {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.hostname = url.hostname.toLowerCase().replace(/^www\./, "");
    return url.origin;
  } catch {
    return null;
  }
}

export function buildWebsiteUrlIndex(records) {
  return [...new Set(
    records
      .map((record) => normalizeWebsiteUrl(record.url))
      .filter(Boolean),
  )];
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function createVaultArchive(envelope) {
  const filename = new TextEncoder().encode(VAULT_ARCHIVE_FILE);
  const contents = new TextEncoder().encode(JSON.stringify({
    format: VAULT_ARCHIVE_FORMAT,
    version: 1,
    vault: envelope,
  }));
  if (contents.length > MAX_ARCHIVE_BYTES - 128) {
    throw new Error("Vault backup is too large to export.");
  }

  const checksum = crc32(contents);
  const localHeader = new Uint8Array(30 + filename.length);
  const localView = new DataView(localHeader.buffer);
  localView.setUint32(0, 0x04034b50, true);
  localView.setUint16(4, 20, true);
  localView.setUint16(6, 0x0800, true);
  localView.setUint32(14, checksum, true);
  localView.setUint32(18, contents.length, true);
  localView.setUint32(22, contents.length, true);
  localView.setUint16(26, filename.length, true);
  localHeader.set(filename, 30);

  const centralHeader = new Uint8Array(46 + filename.length);
  const centralView = new DataView(centralHeader.buffer);
  centralView.setUint32(0, 0x02014b50, true);
  centralView.setUint16(4, 20, true);
  centralView.setUint16(6, 20, true);
  centralView.setUint16(8, 0x0800, true);
  centralView.setUint32(16, checksum, true);
  centralView.setUint32(20, contents.length, true);
  centralView.setUint32(24, contents.length, true);
  centralView.setUint16(28, filename.length, true);
  centralHeader.set(filename, 46);

  const endRecord = new Uint8Array(22);
  const endView = new DataView(endRecord.buffer);
  endView.setUint32(0, 0x06054b50, true);
  endView.setUint16(8, 1, true);
  endView.setUint16(10, 1, true);
  endView.setUint32(12, centralHeader.length, true);
  endView.setUint32(16, localHeader.length + contents.length, true);

  const archive = new Uint8Array(
    localHeader.length + contents.length + centralHeader.length + endRecord.length,
  );
  let offset = 0;
  for (const part of [localHeader, contents, centralHeader, endRecord]) {
    archive.set(part, offset);
    offset += part.length;
  }
  return archive;
}

export function readVaultArchive(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.length < 30 || bytes.length > MAX_ARCHIVE_BYTES) {
    throw new Error("Vault backup has an invalid size.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(0, true) !== 0x04034b50) {
    throw new Error("This file is not a supported Vault backup.");
  }

  const flags = view.getUint16(6, true);
  const compression = view.getUint16(8, true);
  const checksum = view.getUint32(14, true);
  const compressedSize = view.getUint32(18, true);
  const uncompressedSize = view.getUint32(22, true);
  const filenameLength = view.getUint16(26, true);
  const extraLength = view.getUint16(28, true);
  const filenameStart = 30;
  const contentsStart = filenameStart + filenameLength + extraLength;
  const contentsEnd = contentsStart + compressedSize;
  const endRecordStart = bytes.length - 22;
  if (
    flags !== 0x0800 ||
    compression !== 0 ||
    compressedSize !== uncompressedSize ||
    uncompressedSize > MAX_ARCHIVE_BYTES ||
    contentsEnd + 22 > bytes.length ||
    endRecordStart < contentsEnd ||
    view.getUint32(endRecordStart, true) !== 0x06054b50 ||
    view.getUint16(endRecordStart + 8, true) !== 1 ||
    view.getUint16(endRecordStart + 10, true) !== 1 ||
    view.getUint32(endRecordStart + 12, true) !== endRecordStart - contentsEnd ||
    view.getUint32(endRecordStart + 16, true) !== contentsEnd
  ) {
    throw new Error("This Vault backup uses an unsupported or invalid ZIP format.");
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const filename = decoder.decode(bytes.subarray(filenameStart, filenameStart + filenameLength));
  if (filename !== VAULT_ARCHIVE_FILE) {
    throw new Error("The Vault backup archive is missing its data file.");
  }
  const centralStart = contentsEnd;
  if (endRecordStart - centralStart < 46) {
    throw new Error("This Vault backup uses an unsupported or invalid ZIP format.");
  }
  const centralFilenameLength = view.getUint16(centralStart + 28, true);
  if (
    view.getUint32(centralStart, true) !== 0x02014b50 ||
    view.getUint16(centralStart + 8, true) !== 0x0800 ||
    view.getUint16(centralStart + 10, true) !== 0 ||
    view.getUint32(centralStart + 16, true) !== checksum ||
    view.getUint32(centralStart + 20, true) !== compressedSize ||
    view.getUint32(centralStart + 24, true) !== uncompressedSize ||
    view.getUint16(centralStart + 30, true) !== 0 ||
    view.getUint16(centralStart + 32, true) !== 0 ||
    view.getUint32(centralStart + 42, true) !== 0 ||
    centralStart + 46 + centralFilenameLength !== endRecordStart ||
    decoder.decode(bytes.subarray(centralStart + 46, centralStart + 46 + centralFilenameLength)) !== filename
  ) {
    throw new Error("This Vault backup uses an unsupported or invalid ZIP format.");
  }
  const contents = bytes.subarray(contentsStart, contentsStart + compressedSize);
  if (crc32(contents) !== checksum) {
    throw new Error("The Vault backup is damaged or incomplete.");
  }

  let archiveData;
  try {
    archiveData = JSON.parse(decoder.decode(contents));
  } catch {
    throw new Error("The Vault backup data is not valid JSON.");
  }
  if (archiveData?.format !== VAULT_ARCHIVE_FORMAT || archiveData.version !== 1 || !archiveData.vault) {
    throw new Error("This file is not a supported Vault backup.");
  }
  return archiveData.vault;
}

export function mergeVaultRecords(currentRecords, importedRecords) {
  const identity = (record) => JSON.stringify([
    normalizeWebsiteUrl(record.url) || record.url,
    record.name,
    record.username,
    record.password,
    record.totpSecret,
  ]);
  const identities = new Set(currentRecords.map(identity));
  const recordIds = new Set(currentRecords.map((record) => record.id));
  const additions = [];
  for (const record of importedRecords) {
    const key = identity(record);
    if (identities.has(key)) continue;
    identities.add(key);
    let id;
    do {
      id = crypto.randomUUID();
    } while (recordIds.has(id));
    recordIds.add(id);
    additions.push({
      ...record,
      id,
      url: normalizeWebsiteUrl(record.url) || record.url,
    });
  }
  if (currentRecords.length + additions.length > 2000) {
    throw new Error("This import would exceed the 2,000 account limit.");
  }
  return [...currentRecords, ...additions];
}

export function buildFaviconUrl(websiteUrl, faviconEndpoint) {
  try {
    const pageUrl = new URL(websiteUrl);
    if (!["http:", "https:"].includes(pageUrl.protocol)) return null;

    const faviconUrl = new URL(faviconEndpoint);
    faviconUrl.searchParams.set("pageUrl", pageUrl.href);
    faviconUrl.searchParams.set("size", "64");
    return faviconUrl.href;
  } catch {
    return null;
  }
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let start = 0; start < bytes.length; start += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(start, start + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export async function deriveEncryptionKey(masterPassword, salt) {
  const passwordMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: KDF_ITERATIONS },
    passwordMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptVault(key, salt, records) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(records));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: VAULT_AAD },
    key,
    plaintext,
  );

  return {
    version: FORMAT_VERSION,
    kdf: "PBKDF2-SHA-256",
    iterations: KDF_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

function validateRecords(value) {
  if (!Array.isArray(value) || value.length > 2000) {
    throw new Error("Vault data has an invalid format.");
  }

  const ids = new Set();
  for (const record of value) {
    if (
      !record ||
      typeof record.id !== "string" ||
      record.id.length === 0 ||
      ids.has(record.id) ||
      typeof record.name !== "string" ||
      typeof record.url !== "string" ||
      typeof record.username !== "string" ||
      typeof record.password !== "string" ||
      typeof record.totpSecret !== "string"
    ) {
      throw new Error("Vault data has an invalid format.");
    }
    ids.add(record.id);
  }
  return value;
}

export async function decryptVault(envelope, masterPassword) {
  if (
    !envelope ||
    envelope.version !== FORMAT_VERSION ||
    envelope.kdf !== "PBKDF2-SHA-256" ||
    envelope.iterations !== KDF_ITERATIONS
  ) {
    throw new Error("This vault format is not supported.");
  }

  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error("Vault data has an invalid format.");
  }

  const key = await deriveEncryptionKey(masterPassword, salt);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: VAULT_AAD },
    key,
    ciphertext,
  );
  const records = validateRecords(JSON.parse(new TextDecoder().decode(plaintext)));
  return { key, salt, records };
}

const byId = (id) => document.getElementById(id);
let encryptionKey = null;
let vaultSalt = null;
let records = [];
let refreshTimer = null;
let statusTimer = null;
let launchTabId = null;
let launchFlow = null;
let selectedImportFile = null;

function setStatus(message, isError = false) {
  const status = byId("status-message");
  status.textContent = message;
  status.classList.toggle("error", isError);
  clearTimeout(statusTimer);
  if (message) {
    statusTimer = setTimeout(() => {
      status.textContent = "";
      status.classList.remove("error");
    }, 5000);
  }
}

function showScreen(screenId) {
  for (const id of ["setup-screen", "unlock-screen", "accounts-screen"]) {
    byId(id).hidden = id !== screenId;
  }
  byId("lock-button").hidden = screenId !== "accounts-screen";
}

function createField(labelText, value = "") {
  const wrapper = document.createElement("div");
  wrapper.className = "detail-field";
  const label = document.createElement("span");
  label.className = "detail-label";
  label.textContent = labelText;
  const text = document.createElement("span");
  text.className = "detail-value";
  text.textContent = value;
  wrapper.append(label, text);
  return wrapper;
}

function createAction(label, action, recordId, extraClass = "") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `small-button ${extraClass}`.trim();
  button.dataset.action = action;
  button.dataset.id = recordId;
  button.textContent = label;
  return button;
}

function getFaviconUrl(websiteUrl) {
  const endpoint = globalThis.chrome?.runtime?.getURL?.("_favicon/");
  return endpoint && buildFaviconUrl(websiteUrl, endpoint);
}

function createRecordCard(record, index) {
  const card = document.createElement("div");
  card.className = "site-card";
  const cardRow = document.createElement("div");
  cardRow.className = "site-card-row";

  const details = document.createElement("details");
  details.className = "site-card-details";
  details.addEventListener("toggle", () => {
    card.classList.toggle("site-card-open", details.open);
  });

  const summary = document.createElement("summary");
  const icon = document.createElement("span");
  icon.className = `site-icon tone-${index % 4}`;
  icon.setAttribute("aria-hidden", "true");
  const letter = document.createElement("span");
  letter.className = "site-icon-letter";
  letter.textContent = record.name.trim().charAt(0).toUpperCase() || "?";
  icon.append(letter);

  const faviconUrl = getFaviconUrl(record.url);
  if (faviconUrl) {
    const logo = document.createElement("img");
    logo.className = "site-logo";
    logo.alt = "";
    logo.hidden = true;
    logo.addEventListener("load", () => {
      if (logo.naturalWidth === 0) return;
      letter.hidden = true;
      logo.hidden = false;
    }, { once: true });
    logo.addEventListener("error", () => logo.remove(), { once: true });
    logo.src = faviconUrl;
    icon.append(logo);
  }

  const info = document.createElement("span");
  info.className = "site-info";
  const name = document.createElement("span");
  name.className = "site-name";
  name.textContent = record.name;
  const username = document.createElement("span");
  username.className = "site-email";
  username.textContent = record.username || record.url || "No username saved";
  info.append(name, username);

  const meta = document.createElement("span");
  meta.className = "site-meta";
  if (record.totpSecret) {
    const tag = document.createElement("span");
    tag.className = "twofa-tag";
    tag.textContent = "2FA ON";
    meta.append(tag);
  }
  const chevron = document.createElement("span");
  chevron.className = "chevron";
  chevron.setAttribute("aria-hidden", "true");
  chevron.textContent = "⌄";
  meta.append(chevron);
  summary.append(icon, info, meta);
  details.append(summary);

  const panel = document.createElement("div");
  panel.className = "site-details";
  if (record.url) {
    const website = createField("WEBSITE", record.url);
    panel.append(website);
  }
  if (record.username) {
    const login = document.createElement("div");
    login.className = "detail-row";
    login.append(createField("USERNAME", record.username));
    login.append(createAction("Copy", "copy-username", record.id));
    panel.append(login);
  }
  if (record.password) {
    const password = document.createElement("div");
    password.className = "detail-row";
    password.append(createField("PASSWORD", "••••••••••••"));
    password.append(createAction("Copy", "copy-password", record.id));
    panel.append(password);
  }
  if (record.totpSecret) {
    const code = document.createElement("div");
    code.className = "detail-row";
    const codeField = createField("AUTHENTICATOR CODE", "------");
    codeField.querySelector(".detail-value").classList.add("code-value");
    codeField.dataset.codeField = record.id;
    const timer = document.createElement("span");
    timer.className = "expires";
    timer.dataset.timerFor = record.id;
    const codeRow = document.createElement("div");
    codeRow.className = "code-content";
    codeRow.append(codeField, timer);
    code.append(codeRow, createAction("Copy", "copy-totp", record.id));
    panel.append(code);
  }

  if (!panel.childElementCount) {
    const empty = document.createElement("span");
    empty.className = "empty-detail";
    empty.textContent = "No login details saved yet.";
    panel.append(empty);
  }

  const actions = document.createElement("div");
  actions.className = "record-actions";
  actions.append(
    createAction("Edit", "edit", record.id),
    createAction("Delete", "delete", record.id, "delete-button"),
  );
  panel.append(actions);
  details.append(panel);

  cardRow.append(details, createAction("Fill fields", "fill", record.id, "list-fill-button"));
  card.append(cardRow);
  return card;
}

function renderRecords(displayRecords = records) {
  const list = byId("site-list");
  list.replaceChildren();
  const counts = getRecordCounts(records);
  byId("overview-accounts").textContent = String(counts.accounts);
  byId("overview-codes").textContent = String(counts.base32Codes);
  byId("overview-passwords").textContent = String(counts.passwords);
  byId("account-count").textContent = `${displayRecords.length} ${displayRecords.length === 1 ? "website" : "websites"}`;

  if (displayRecords.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = records.length === 0
      ? "Your vault is empty. Add a website to get started."
      : "No saved login was found for this website.";
    list.append(empty);
  } else {
    displayRecords.forEach((record, index) => list.append(createRecordCard(record, index)));
  }
  refreshTotpCodes();
}

async function refreshTotpCodes() {
  const now = Date.now();
  const secondsRemaining = 30 - Math.floor((now / 1000) % 30);
  const totpRecords = records.filter((record) => record.totpSecret);
  for (const record of totpRecords) {
    const codeField = document.querySelector(`[data-code-field="${CSS.escape(record.id)}"] .detail-value`);
    const timer = document.querySelector(`[data-timer-for="${CSS.escape(record.id)}"]`);
    if (!codeField || !timer) continue;
    try {
      codeField.textContent = await generateTotp(record.totpSecret, now);
      timer.textContent = `Refreshes in ${secondsRemaining}s`;
    } catch (error) {
      codeField.textContent = "Invalid secret";
      timer.textContent = "";
      console.error("Could not generate this authenticator code.", error);
    }
  }
}

async function persistRecords(nextRecords) {
  const envelope = await encryptVault(encryptionKey, vaultSalt, nextRecords);
  await chrome.storage.local.set({
    [STORAGE_KEY]: envelope,
    [WEBSITE_URL_INDEX_KEY]: buildWebsiteUrlIndex(nextRecords),
  });
}

function showAccounts() {
  showScreen("accounts-screen");
  renderRecords();
  clearInterval(refreshTimer);
  refreshTimer = setInterval(refreshTotpCodes, 1000);
  if (launchTabId && launchFlow === "generate-password") {
    void generatePasswordForTarget();
  } else if (launchTabId && launchFlow === "check-login") {
    void showSavedLoginsForTarget();
  } else {
    void offerPendingCredential(launchFlow === "save-login" ? launchTabId : null);
  }
}

async function generatePasswordForTarget() {
  try {
    const details = await chrome.tabs.sendMessage(launchTabId, { type: "get-signup-details" });
    if (!details?.ok) {
      setStatus(details?.error || "No account creation form was found on this page.", true);
      return;
    }
    const url = normalizeWebsiteUrl(details.url);
    if (!url) {
      setStatus("The account website address is invalid.", true);
      return;
    }

    const password = generateStrongPassword();
    const username = typeof details.username === "string" ? details.username.trim() : "";
    let filled = false;
    try {
      const fillResult = await chrome.tabs.sendMessage(launchTabId, {
        type: "fill-generated-password",
        password,
      });
      filled = Boolean(fillResult?.ok);
    } catch (error) {
      console.error("Could not fill the generated account password.", error);
    }

    openEntryDialog();
    byId("entry-name").value = new URL(url).hostname;
    byId("entry-url").value = url;
    byId("entry-username").value = username;
    byId("entry-password").value = password;
    byId("entry-dialog-title").textContent = "Save generated password?";
    byId("entry-save").textContent = "Save account";
    setStatus(
      filled
        ? "Vault generated and filled a password. Add or edit the account details, then save to keep it."
        : "Vault generated a password, but could not fill the page. Review the details and save to keep it.",
      !filled,
    );
  } catch (error) {
    console.error("Could not generate an account password.", error);
    setStatus("Could not generate a password for this account.", true);
  }
}

function openEntryDialog(record = null, pendingCredential = null) {
  const form = byId("entry-form");
  form.reset();
  byId("entry-error").textContent = "";
  byId("entry-id").value = record?.id || "";
  byId("entry-name").value = record?.name || pendingCredential?.name || "";
  byId("entry-url").value = record?.url || pendingCredential?.url || "";
  byId("entry-username").value = record?.username || pendingCredential?.username || "";
  byId("entry-password").value = record?.password || pendingCredential?.password || "";
  byId("entry-password-status").textContent = "";
  byId("entry-totp").value = record?.totpSecret || "";
  byId("pending-ignore").hidden = !pendingCredential;
  byId("entry-save").textContent = pendingCredential ? "Save detected login" : "Save website";
  byId("entry-dialog-title").textContent = record
    ? pendingCredential
      ? "Update detected login?"
      : "Edit website"
    : pendingCredential
      ? "Save detected login?"
      : "Add a website";
  byId("entry-dialog").dataset.pendingId = pendingCredential?.id || "";
  byId("entry-dialog").showModal();
  byId("entry-name").focus();
}

async function removePendingCredential(pendingId) {
  const result = await chrome.storage.session.get(PENDING_CREDENTIALS_KEY);
  const pending = result[PENDING_CREDENTIALS_KEY] || [];
  await chrome.storage.session.set({
    [PENDING_CREDENTIALS_KEY]: pending.filter((item) => item.id !== pendingId),
  });
}

async function offerPendingCredential(targetTabId = null) {
  try {
    const result = await chrome.storage.session.get(PENDING_CREDENTIALS_KEY);
    const pending = result[PENDING_CREDENTIALS_KEY] || [];
    const candidate = targetTabId
      ? pending.find((item) => item.tabId === targetTabId)
      : pending[0];
    if (!candidate) {
      if (targetTabId) setStatus("No submitted login was found to save.", true);
      return;
    }

    const normalizedUrl = normalizeWebsiteUrl(candidate.url);
    if (!normalizedUrl) {
      await removePendingCredential(candidate.id);
      throw new Error("A detected login had an invalid website address and was discarded.");
    }
    const name = new URL(normalizedUrl).hostname;
    const existingRecord = findMatchingRecord(records, normalizedUrl, candidate.username);
    if (existingRecord?.password === candidate.password) {
      await removePendingCredential(candidate.id);
      setStatus(`${existingRecord.name} is already saved for this login.`);
      return;
    }
    const draft = existingRecord
      ? { ...existingRecord, url: normalizedUrl, password: candidate.password }
      : null;
    openEntryDialog(draft, { ...candidate, url: normalizedUrl, name });
  } catch (error) {
    console.error("Could not load a detected login.", error);
    setStatus("Could not load a detected login from this browser session.", true);
  }
}

async function showSavedLoginsForTarget() {
  try {
    const result = await chrome.tabs.sendMessage(launchTabId, { type: "get-page-url" });
    const matchingRecords = findRecordsForWebsite(records, result?.url);
    byId("accounts-heading").textContent = matchingRecords.length > 1
      ? "Choose an account"
      : "Accounts for this website";
    renderRecords(matchingRecords);
    if (matchingRecords.length === 1) {
      await fillRecordOnCurrentPage(matchingRecords[0]);
    } else {
      setStatus(
        matchingRecords.length > 1
          ? "Choose which saved account to fill."
          : "Unlock complete. No saved login was found for this website.",
        matchingRecords.length === 0,
      );
    }
  } catch (error) {
    console.error("Could not check the current website for saved logins.", error);
    setStatus("Could not check this page. Return to it and try again.", true);
  }
}

async function exportVault() {
  try {
    const envelope = await encryptVault(encryptionKey, vaultSalt, records);
    const archive = createVaultArchive(envelope);
    const downloadUrl = URL.createObjectURL(new Blob([archive], { type: "application/vnd.vault+zip" }));
    const download = document.createElement("a");
    download.href = downloadUrl;
    download.download = "vault-backup.vault";
    download.click();
    setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000);
    setStatus("Encrypted vault backup exported. Keep the file and master password safe.");
  } catch (error) {
    console.error("Could not export the encrypted vault.", error);
    setStatus("Could not export the vault backup.", true);
  }
}

async function handleImportVault(event) {
  event.preventDefault();
  const submit = byId("import-submit");
  const errorMessage = byId("import-error");
  if (!selectedImportFile) {
    errorMessage.textContent = "Choose a .vault backup file to import.";
    return;
  }
  if (selectedImportFile.size > 10 * 1024 * 1024) {
    errorMessage.textContent = "The selected backup is too large to import.";
    return;
  }

  submit.disabled = true;
  errorMessage.textContent = "";
  try {
    const archiveBytes = new Uint8Array(await selectedImportFile.arrayBuffer());
    const importedEnvelope = readVaultArchive(archiveBytes);
    const importedVault = await decryptVault(importedEnvelope, byId("import-password").value);
    const mergedRecords = mergeVaultRecords(records, importedVault.records);
    const addedCount = mergedRecords.length - records.length;
    if (addedCount === 0) {
      byId("import-dialog").close();
      byId("import-form").reset();
      selectedImportFile = null;
      setStatus("This backup contains no new accounts. Your vault was not changed.");
      return;
    }

    const confirmed = confirm(
      `Merge ${addedCount} new ${addedCount === 1 ? "account" : "accounts"} into this vault? Existing accounts will not be replaced or deleted.`,
    );
    if (!confirmed) {
      byId("import-dialog").close();
      byId("import-form").reset();
      selectedImportFile = null;
      setStatus("Import cancelled. Your vault was not changed.");
      return;
    }

    await persistRecords(mergedRecords);
    records = mergedRecords;
    byId("import-dialog").close();
    byId("import-form").reset();
    selectedImportFile = null;
    renderRecords();
    setStatus(`${addedCount} ${addedCount === 1 ? "account" : "accounts"} imported. Existing accounts were kept.`);
  } catch (error) {
    console.error("Could not import the encrypted vault backup.", error);
    errorMessage.textContent = error.message || "Could not import this backup. Check its password and file.";
  } finally {
    submit.disabled = false;
  }
}

async function handleSetup(event) {
  event.preventDefault();
  const password = byId("setup-password").value;
  if (password.length < 6) {
    setStatus("Choose a master password with at least 6 characters.", true);
    return;
  }
  if (password !== byId("setup-confirm").value) {
    setStatus("Those master passwords don't match.", true);
    return;
  }

  const submit = byId("setup-submit");
  submit.disabled = true;
  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveEncryptionKey(password, salt);
    const envelope = await encryptVault(key, salt, []);
    await chrome.storage.local.set({
      [STORAGE_KEY]: envelope,
      [WEBSITE_URL_INDEX_KEY]: [],
    });
    encryptionKey = key;
    vaultSalt = salt;
    records = [];
    byId("setup-form").reset();
    showAccounts();
  } catch (error) {
    console.error("Could not create the encrypted vault.", error);
    setStatus("Could not create the vault. Check extension storage and try again.", true);
  } finally {
    submit.disabled = false;
  }
}

async function handleUnlock(event) {
  event.preventDefault();
  const submit = byId("unlock-submit");
  submit.disabled = true;
  try {
    const result = await chrome.storage.local.get(STORAGE_KEY);
    const envelope = result[STORAGE_KEY];
    if (!envelope) {
      showScreen("setup-screen");
      setStatus("No vault was found. Create a new one to continue.", true);
      return;
    }
    const unlocked = await decryptVault(envelope, byId("unlock-password").value);
    await chrome.storage.local.set({
      [WEBSITE_URL_INDEX_KEY]: buildWebsiteUrlIndex(unlocked.records),
    });
    encryptionKey = unlocked.key;
    vaultSalt = unlocked.salt;
    records = unlocked.records;
    byId("unlock-form").reset();
    showAccounts();
  } catch (error) {
    console.error("Could not unlock the vault.", error);
    setStatus("Couldn't unlock the vault. Check your password or stored vault data.", true);
  } finally {
    submit.disabled = false;
  }
}

async function handleSaveEntry(event) {
  event.preventDefault();
  const form = byId("entry-form");
  const id = byId("entry-id").value || crypto.randomUUID();
  const totpSecret = byId("entry-totp").value.trim();
  if (totpSecret) {
    try {
      decodeBase32(totpSecret);
    } catch (error) {
      byId("entry-error").textContent = error.message;
      byId("entry-totp").focus();
      return;
    }
  }

  const enteredUrl = byId("entry-url").value.trim();
  const url = enteredUrl ? normalizeWebsiteUrl(enteredUrl) : "";
  if (enteredUrl && !url) {
    byId("entry-error").textContent = "Enter a valid website address starting with http:// or https://.";
    byId("entry-url").focus();
    return;
  }

  const record = {
    id,
    name: byId("entry-name").value.trim(),
    url,
    username: byId("entry-username").value.trim(),
    password: byId("entry-password").value,
    totpSecret,
  };
  const existingIndex = records.findIndex((item) => item.id === id);
  const nextRecords = [...records];
  if (existingIndex === -1) nextRecords.unshift(record);
  else nextRecords[existingIndex] = record;

  const submit = byId("entry-save");
  submit.disabled = true;
  form.setAttribute("aria-busy", "true");
  try {
    await persistRecords(nextRecords);
    records = nextRecords;
    const pendingId = byId("entry-dialog").dataset.pendingId;
    let pendingRemovalFailed = false;
    if (pendingId) {
      try {
        await removePendingCredential(pendingId);
      } catch (error) {
        console.error("Could not clear the detected login after saving it.", error);
        pendingRemovalFailed = true;
      }
    }
    byId("entry-dialog").close();
    renderRecords();
    byId("entry-dialog").dataset.pendingId = "";
    byId("pending-ignore").hidden = true;
    byId("entry-save").textContent = "Save website";
    setStatus(
      pendingRemovalFailed
        ? "Website saved, but the detected login could not be cleared from this session."
        : "Website saved.",
      pendingRemovalFailed,
    );
  } catch (error) {
    console.error("Could not save the encrypted vault.", error);
    byId("entry-error").textContent = "Could not save changes. Your vault was not updated.";
  } finally {
    submit.disabled = false;
    form.setAttribute("aria-busy", "false");
  }
}

async function handleIgnorePendingCredential() {
  const pendingId = byId("entry-dialog").dataset.pendingId;
  if (!pendingId) return;
  try {
    await removePendingCredential(pendingId);
    byId("entry-dialog").close();
    byId("entry-dialog").dataset.pendingId = "";
    byId("pending-ignore").hidden = true;
    byId("entry-save").textContent = "Save website";
    setStatus("Detected login ignored.");
  } catch (error) {
    console.error("Could not ignore the detected login.", error);
    setStatus("Could not clear the detected login from this session.", true);
  }
}

async function fillRecordOnCurrentPage(record) {
  try {
    const [activeTab] = launchTabId
      ? [null]
      : await chrome.tabs.query({ active: true, currentWindow: true });
    const targetTabId = launchTabId || activeTab?.id;
    if (!targetTabId) {
      setStatus("Could not find the active browser tab.", true);
      return;
    }
    const totpCode = record.totpSecret ? await generateTotp(record.totpSecret) : "";
    const result = await chrome.tabs.sendMessage(targetTabId, {
      type: "fill-credentials",
      record: {
        url: record.url,
        username: record.username,
        password: record.password,
        totpCode,
      },
    });
    if (!result?.ok) {
      setStatus(result?.error || "Could not fill this page.", true);
      return;
    }
    setStatus(result.message);
    if (launchTabId && launchFlow === "check-login") {
      try {
        await chrome.tabs.sendMessage(launchTabId, { type: "close-vault-overlay" });
      } catch (error) {
        console.error("Could not close the Vault overlay after autofill.", error);
      }
    }
  } catch (error) {
    console.error("Could not fill the active page.", error);
    setStatus("Could not reach this page. Check its URL and extension access.", true);
  }
}

async function handleRecordAction(event) {
  const button = event.target instanceof Element ? event.target.closest("button[data-action]") : null;
  if (!button) return;
  const record = records.find((item) => item.id === button.dataset.id);
  if (!record) return;

  if (button.dataset.action === "edit") {
    openEntryDialog(record);
    return;
  }
  if (button.dataset.action === "delete") {
    if (!confirm(`Delete ${record.name} from your vault?`)) return;
    const nextRecords = records.filter((item) => item.id !== record.id);
    try {
      await persistRecords(nextRecords);
      records = nextRecords;
      renderRecords();
      setStatus(`${record.name} deleted.`);
    } catch (error) {
      console.error("Could not delete the vault entry.", error);
      setStatus("Could not delete this website. Your vault was not updated.", true);
    }
    return;
  }

  if (button.dataset.action === "fill") {
    await fillRecordOnCurrentPage(record);
    return;
  }

  try {
    let value;
    if (button.dataset.action === "copy-password") value = record.password;
    else if (button.dataset.action === "copy-username") value = record.username;
    else if (button.dataset.action === "copy-totp") value = await generateTotp(record.totpSecret);
    if (!value) {
      setStatus("There is nothing to copy for this field.", true);
      return;
    }
    await navigator.clipboard.writeText(value);
    setStatus("Copied to clipboard.");
  } catch (error) {
    console.error("Could not copy to the clipboard.", error);
    setStatus("Could not access the clipboard. Check extension permissions.", true);
  }
}

function lockVault() {
  clearInterval(refreshTimer);
  encryptionKey = null;
  vaultSalt = null;
  records = [];
  for (const dialogId of ["entry-dialog", "import-dialog"]) {
    const dialog = byId(dialogId);
    if (dialog.open) dialog.close();
  }
  byId("entry-form").reset();
  byId("import-form").reset();
  byId("import-file").value = "";
  selectedImportFile = null;
  byId("site-list").replaceChildren();
  byId("overview-accounts").textContent = "0";
  byId("overview-codes").textContent = "0";
  byId("overview-passwords").textContent = "0";
  byId("account-count").textContent = "0 websites";
  byId("unlock-password").value = "";
  showScreen("unlock-screen");
  setStatus("");
}

async function initialize() {
  const launchParams = new URLSearchParams(window.location.search);
  document.body.classList.toggle("standalone", launchParams.get("standalone") === "1");
  const parsedTabId = Number(launchParams.get("targetTab"));
  launchTabId = Number.isSafeInteger(parsedTabId) && parsedTabId > 0 ? parsedTabId : null;
  launchFlow = ["check-login", "save-login", "generate-password"].includes(launchParams.get("flow"))
    ? launchParams.get("flow")
    : null;

  byId("setup-form").addEventListener("submit", handleSetup);
  byId("unlock-form").addEventListener("submit", handleUnlock);
  byId("entry-form").addEventListener("submit", handleSaveEntry);
  byId("add-entry").addEventListener("click", () => openEntryDialog());
  byId("lock-button").addEventListener("click", lockVault);
  byId("site-list").addEventListener("click", handleRecordAction);
  byId("entry-cancel").addEventListener("click", () => byId("entry-dialog").close());
  byId("pending-ignore").addEventListener("click", handleIgnorePendingCredential);
  byId("export-vault").addEventListener("click", exportVault);
  byId("import-vault").addEventListener("click", () => byId("import-file").click());
  byId("import-file").addEventListener("change", () => {
    const [file] = byId("import-file").files;
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".vault")) {
      setStatus("Choose a Vault backup file with the .vault extension.", true);
      byId("import-file").value = "";
      return;
    }
    selectedImportFile = file;
    byId("import-file-name").textContent = `Selected file: ${file.name}`;
    byId("import-error").textContent = "";
    byId("import-password").value = "";
    byId("import-dialog").showModal();
    byId("import-password").focus();
  });
  byId("import-form").addEventListener("submit", handleImportVault);
  byId("import-dialog").addEventListener("close", () => {
    if (byId("import-dialog").open) return;
    selectedImportFile = null;
    byId("import-file").value = "";
  });
  byId("import-cancel").addEventListener("click", () => {
    byId("import-dialog").close();
    byId("import-form").reset();
    byId("import-file").value = "";
    selectedImportFile = null;
  });
  byId("generate-password").addEventListener("click", () => {
    byId("entry-password").value = generateStrongPassword();
    byId("entry-password-status").textContent = "Strong password generated by Vault. Save the website to keep it.";
  });
  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type !== "idle-lock" || !encryptionKey) return;
    lockVault();
    setStatus("Vault locked after 5 minutes of inactivity.");
  });

  try {
    const result = await chrome.storage.local.get(STORAGE_KEY);
    showScreen(result[STORAGE_KEY] ? "unlock-screen" : "setup-screen");
  } catch (error) {
    console.error("Could not access extension storage.", error);
    showScreen("setup-screen");
    setStatus("Could not access extension storage. Check the extension permissions.", true);
  }
}

if (typeof document !== "undefined") {
  initialize();
  window.addEventListener("pagehide", () => {
    clearInterval(refreshTimer);
    encryptionKey = null;
    vaultSalt = null;
    records = [];
  });
}
