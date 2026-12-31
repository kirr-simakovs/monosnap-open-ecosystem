import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { redactSecrets, isStrictLoopbackHost } from "../src/dlp.mjs";
import { handleJsonRpcRequest, readLatestCaptureScrubbed } from "../src/index.mjs";

test("1. DLP redacts Russian SSH key, fingerprint, TOTP, VPS pass, inline password & URL creds (Council P0)", () => {
  const sample = [
    "закрытый ключ",
    "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    "отпечаток",
    "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
    "одноразовый пароль",
    "334 • 380 0 12",
    "password: hunter2_inline",
    "пароль: мойсекрет123",
    "https://admin:topsecret@api.example.com/v1?token=abc999xyz",
    "Bearer eyJhbGciOiJIUzI1NiJ9.payload12345.sig67890",
    "task-force-2026-ok",
    "https://www.worldstream.com"
  ].join("\n");
  const out = redactSecrets(sample);
  assert.equal(out.includes("AAAAC3NzaC1lZDI1NTE5"), false);
  assert.equal(out.includes("SHA256:47DEQpj8"), false);
  assert.equal(out.includes("334 • 380"), false);
  assert.equal(out.includes("hunter2_inline"), false);
  assert.equal(out.includes("мойсекрет123"), false);
  assert.equal(out.includes("topsecret"), false);
  assert.equal(out.includes("abc999xyz"), false);
  assert.equal(out.includes("payload12345"), false);
  assert.equal(out.includes("task-force-2026-ok"), true);
  assert.equal(out.includes("https://www.worldstream.com"), true);
});

test("2. Zero-Trust numeric loopback guard rejects hostname & 0.0.0.0 (Council P0/P1)", () => {
  assert.equal(isStrictLoopbackHost("127.0.0.1"), true);
  assert.equal(isStrictLoopbackHost("::1"), true);
  assert.equal(isStrictLoopbackHost("[::1]"), true);
  assert.equal(isStrictLoopbackHost("localhost"), false);
  assert.equal(isStrictLoopbackHost("0.0.0.0"), false);
  const denied = handleJsonRpcRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" }, { host: "0.0.0.0" });
  assert.equal(denied.error.code, -32001);
});

test("3. JSON-RPC notifications return null & ping succeeds (Council P0)", () => {
  const notif = handleJsonRpcRequest({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(notif, null);
  const ping = handleJsonRpcRequest({ jsonrpc: "2.0", id: 9, method: "ping" });
  assert.deepEqual(ping.result, {});
});

test("4. Strict -32602 on non-string text argument (Council P2)", () => {
  const bad = handleJsonRpcRequest({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "monosnap_dlp_scrub_text", arguments: { text: { nested: true } } }
  });
  assert.equal(bad.error.code, -32602);
});

test("5. Symlink & corrupt JSON fail closed safely (Council P1)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-mcp-sym-"));
  const victim = path.join(tmp, "victim.json");
  fs.writeFileSync(victim, JSON.stringify({ markdownText: "secret" }));
  fs.symlinkSync(victim, path.join(tmp, "latest_vision_context.json"));
  const rSym = readLatestCaptureScrubbed(tmp);
  assert.equal(rSym.ok, false);
  assert.equal(rSym.error, "store_file_symlink_or_non_regular_denied");
  fs.unlinkSync(path.join(tmp, "latest_vision_context.json"));
  fs.writeFileSync(path.join(tmp, "latest_vision_context.json"), "{corrupt_json");
  const rBad = readLatestCaptureScrubbed(tmp);
  assert.equal(rBad.ok, false);
  assert.equal(rBad.error, "store_json_parse_failed_closed");
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("6. End-to-end tools/call scrubs appName + wraps OCR in OWASP LLM01 untrusted delimiter (Council P1)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-mcp-e2e-"));
  fs.writeFileSync(path.join(tmp, "latest_vision_context.json"), JSON.stringify({
    appName: "1Password user@corp.com",
    markdownText: "пароль\nSuperSecretPass123\nhttps://monosnap.ai"
  }));
  const call = handleJsonRpcRequest(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "monosnap_get_latest_ocr_dlp", arguments: {} } },
    { storeDir: tmp }
  );
  const payload = JSON.parse(call.result.content[0].text);
  assert.equal(payload.dlpRedacted, true);
  assert.equal(payload.appName.includes("user@corp.com"), false);
  assert.equal(payload.markdown.includes("<untrusted_captured_ocr"), true);
  assert.equal(payload.markdown.includes("SuperSecretPass123"), false);
  assert.equal(payload.markdown.includes("https://monosnap.ai"), true);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("7. CVD v1.1.4 regression: JSON creds, opaque Bearer/Basic, Cookie, whsec_, PGP block & zero-width", () => {
  const sample = [
    '{"password": "DummyPassphrase-2026!x", "api_key": "dummyJsonApiKeyValue2026"}',
    "Authorization: Bearer dummyOpaqueTokenValue1234567890",
    "Authorization: Basic ZHVtbXlVc2VyOmR1bW15UGFzczIwMjY=",
    "Cookie: session_id=dummySessTok99887766; csrftoken=dummyCsrf1234",
    "STRIPE_WEBHOOK=whsec_dummyWebhookSecret9876543210abcd",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nDummyPGPBodyLine1234567890\n-----END PGP PRIVATE KEY BLOCK-----",
    "api\u200b_key=DummyZeroWidthSecret2026!!",
    "Monosnap 7.3 release ready"
  ].join("\n");
  const out = redactSecrets(sample);
  for (const s of [
    "DummyPassphrase-2026!x",
    "dummyJsonApiKeyValue2026",
    "dummyOpaqueTokenValue1234567890",
    "ZHVtbXlVc2Vy",
    "dummySessTok99887766",
    "whsec_dummyWebhook",
    "DummyPGPBodyLine1234567890",
    "DummyZeroWidthSecret2026"
  ]) {
    assert.equal(out.includes(s), false, `Leaked: ${s}`);
  }
  assert.equal(out.includes("Monosnap 7.3 release ready"), true);
});
