import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeBase32,
  decryptVault,
  deriveEncryptionKey,
  encryptVault,
  buildFaviconUrl,
  getRecordCounts,
  generateTotp,
  findMatchingRecord,
  findRecordsForWebsite,
  matchesWebsiteUrl,
  buildWebsiteUrlIndex,
  createVaultArchive,
  mergeVaultRecords,
  generateStrongPassword,
  normalizeWebsiteUrl,
  readVaultArchive,
} from "./vault.mjs";

test("generates the RFC 6238 six-digit SHA-1 test code", async () => {
  const code = await generateTotp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59_000);
  assert.equal(code, "287082");
});

test("decodes Base32 secrets and rejects malformed values", () => {
  assert.deepEqual(
    [...decodeBase32("JBSWY3DPEHPK3PXP")],
    [72, 101, 108, 108, 111, 33, 222, 173, 190, 239],
  );
  assert.throws(() => decodeBase32("not a secret!"), /valid Base32/);
});

test("counts accounts, Base32 secrets, and saved passwords independently", () => {
  const records = [
    { totpSecret: "BASE32", password: "one" },
    { totpSecret: "", password: "two" },
    { totpSecret: "ANOTHER", password: "" },
  ];

  assert.deepEqual(getRecordCounts(records), {
    accounts: 3,
    base32Codes: 2,
    passwords: 2,
  });
  assert.deepEqual(getRecordCounts([]), { accounts: 0, base32Codes: 0, passwords: 0 });
});

test("matches saved logins by website domain and username", () => {
  const saved = {
    id: "site-1",
    url: "https://example.com/account",
    username: "person@example.com",
    password: "saved-password",
  };
  const records = [saved];

  assert.equal(findMatchingRecord(records, "https://example.com/account", "person@example.com"), saved);
  assert.equal(findMatchingRecord(records, "https://example.com/login", "person@example.com"), saved);
  assert.equal(findMatchingRecord(records, "https://example.com/account/profile", "person@example.com"), saved);
  assert.equal(findMatchingRecord(records, "https://example.com/account", "another@example.com"), null);
  assert.equal(findMatchingRecord(records, "https://sub.example.com/login", "person@example.com"), null);
  assert.equal(findMatchingRecord(records, "https://example.com/login", " "), null);
});

test("matches saved website domains across paths but not protocols", () => {
  assert.equal(matchesWebsiteUrl("https://www.example.com/login/", "https://example.com/login"), true);
  assert.equal(matchesWebsiteUrl("https://example.com/login", "https://example.com/login/help"), true);
  assert.equal(matchesWebsiteUrl("https://example.com/login", "https://example.com/register"), true);
  assert.equal(matchesWebsiteUrl("https://example.com/login", "http://example.com/login"), false);
});

test("lists saved logins matching the website domain across paths", () => {
  const records = [
    { id: "one", url: "https://example.com/login" },
    { id: "two", url: "https://example.com/login/other" },
    { id: "sibling-path", url: "https://example.com/settings" },
    { id: "three", url: "https://sub.example.com/login" },
    { id: "four", url: "invalid" },
  ];

  assert.deepEqual(
    findRecordsForWebsite(records, "https://example.com/login/other"),
    records.slice(0, 3),
  );
  assert.deepEqual(findRecordsForWebsite(records, "invalid"), []);
});

test("keeps all saved accounts for the same website", () => {
  const records = [
    { id: "one", url: "https://example.com", username: "first@example.com" },
    { id: "two", url: "https://example.com", username: "second@example.com" },
  ];

  assert.deepEqual(findRecordsForWebsite(records, "https://example.com/login"), records);
});

test("creates and validates a ZIP archive containing only the encrypted vault envelope", async () => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveEncryptionKey("backup master password", salt);
  const envelope = await encryptVault(key, salt, [{
    id: "site-1",
    name: "Example",
    url: "https://example.com",
    username: "person@example.com",
    password: "secret account password",
    totpSecret: "",
  }]);

  const archive = createVaultArchive(envelope);
  assert.deepEqual(readVaultArchive(archive), envelope);
  assert.equal(new TextDecoder().decode(archive).includes("secret account password"), false);

  const damagedArchive = archive.slice();
  damagedArchive[40] ^= 1;
  assert.throws(() => readVaultArchive(damagedArchive), /damaged|JSON/);
  assert.throws(() => readVaultArchive(new Uint8Array([1, 2, 3])), /invalid size/);
});

test("merges imported accounts without replacing or deleting existing records", () => {
  const existing = {
    id: "existing",
    name: "Example",
    url: "https://example.com",
    username: "person@example.com",
    password: "current-password",
    totpSecret: "",
  };
  const sameEntry = { ...existing, id: "from-backup", url: "https://www.example.com/login" };
  const secondAccount = { ...existing, id: "second", username: "other@example.com", password: "other-password" };

  const merged = mergeVaultRecords([existing], [sameEntry, secondAccount]);
  assert.equal(merged.length, 2);
  assert.equal(merged[0], existing);
  assert.equal(merged[1].username, "other@example.com");
  assert.notEqual(merged[1].id, secondAccount.id);
  assert.equal(merged[1].url, "https://example.com");
});

test("builds a deduplicated index containing only valid website URLs", () => {
  assert.deepEqual(buildWebsiteUrlIndex([
    { url: "https://example.com/login" },
    { url: "https://example.com/login" },
    { url: "" },
    { url: "javascript:alert(1)" },
    { url: "https://other.example.com/" },
    { url: "https://example.com/account?token=private#section" },
  ]), [
    "https://example.com",
    "https://other.example.com",
  ]);
});

test("normalizes website URLs to their origin", () => {
  assert.equal(normalizeWebsiteUrl("https://www.github.com/login?next=private#section"), "https://github.com");
  assert.equal(normalizeWebsiteUrl("https://example.com:8443/register"), "https://example.com:8443");
  assert.equal(normalizeWebsiteUrl("javascript:alert(1)"), null);
});

test("generates a cryptographically random password with all character classes", () => {
  const password = generateStrongPassword();
  assert.equal(password.length, 20);
  assert.match(password, /[a-z]/);
  assert.match(password, /[A-Z]/);
  assert.match(password, /[0-9]/);
  assert.match(password, /[^a-zA-Z0-9]/);
  assert.throws(() => generateStrongPassword(3), /between 4 and 128/);
});

test("builds local favicon URLs only for HTTP and HTTPS websites", () => {
  const faviconUrl = buildFaviconUrl(
    "https://example.com/account",
    "chrome-extension://test-id/_favicon/",
  );
  const parsed = new URL(faviconUrl);

  assert.equal(parsed.searchParams.get("pageUrl"), "https://example.com/account");
  assert.equal(parsed.searchParams.get("size"), "64");
  assert.equal(buildFaviconUrl("javascript:alert(1)", "chrome-extension://test-id/_favicon/"), null);
  assert.equal(buildFaviconUrl("not a url", "chrome-extension://test-id/_favicon/"), null);
});

test("round-trips records through authenticated encryption", async () => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveEncryptionKey("correct horse battery staple", salt);
  const records = [{
    id: "site-1",
    name: "Example",
    url: "https://example.com",
    username: "user@example.com",
    password: "example password",
    totpSecret: "JBSWY3DPEHPK3PXP",
  }];
  const envelope = await encryptVault(key, salt, records);

  assert.equal(envelope.version, 1);
  assert.equal(envelope.ciphertext.includes("example password"), false);
  assert.deepEqual((await decryptVault(envelope, "correct horse battery staple")).records, records);
  await assert.rejects(decryptVault(envelope, "incorrect password"));
});
