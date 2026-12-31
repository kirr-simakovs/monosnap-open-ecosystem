// Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
// Council-Hardened Zero-Trust EN + RU DLP Redactor (Build 283 / Phase 108 Critique-to-CI)

export const MAX_DLP_INPUT_CHARS = 524_288; // 512 KB ReDoS safety cap

const INVISIBLE_FORMAT_RE = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
const STANDALONE_LABEL_RE = /^[\s•\-*·:>[\]]*(?:password|passwd|pwd|passphrase|passcode|one[-\s]?time\s*password|login|username|secret|api\s*key|private\s*key|public\s*key|ssh(?:[-\s]?key)?|fingerprint|otp|totp|url[-\s]?address|ip[-\s]?address|пароль|пароли|одноразовый\s*пароль|логин|имя\s*пользователя|имя|закрытый\s*ключ|открытый\s*ключ|приватный\s*ключ|публичный\s*ключ|секретный\s*ключ|ssh[-\s]*ключ|отпечаток|url[-\s]?адрес|ip[-\s]?адрес)[:=\s]*$/i;
const MULTI_KEY_LABEL_RE = /(?:private\s*key|public\s*key|ssh[-\s]*key|закрытый\s*ключ|открытый\s*ключ|приватный\s*ключ|публичный\s*ключ|секретный\s*ключ|ssh[-\s]*ключ|отпечаток)/i;
const URL_QUERY_PAIR_RE = /([?&;])([^=&;#\s\x00]{1,96}=)([^&#;\s"'\x00]{1,512})/g;
const SENSITIVE_QUERY_KEYS = new Set([
  "token", "access_token", "refresh_token", "id_token", "auth_token", "apikey", "api_key",
  "key", "secret", "client_secret", "password", "passwd", "pwd", "auth", "authorization",
  "sig", "signature", "session", "session_id", "sid", "credential", "private_key"
]);

const SECRET_PATTERNS = [
  /-----BEGIN (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----[\s\S]{1,32768}?-----END (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----/g,
  /-----BEGIN (?:[A-Z0-9 ]{0,48})PRIVATE KEY(?: BLOCK)?-----[\s\S]*/g,
  /(?:https?|ftp|sftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/[^/\s"'@:]{1,128}:[^/\s"'@]{1,128}@[^\s"']*/gi,
  /(?:proxy-)?authorization[ \t]*[:=][ \t]*['"]?(?:bearer|basic|token|apikey|api-key|digest|aws4-hmac-sha256|oauth|hmac)[ \t]+[^\r\n'"\x00]{1,512}(?:\r?\n[ \t]+[^\r\n'"\x00]{1,512})*/gi,
  /^(?:set-)?cookie[ \t]*:[ \t]*[^\r\n\x00]{1,1024}(?:\r?\n[ \t]+[^\r\n\x00]{1,1024})*/gim,
  /['"]?(?:(?:x[_-])?(?:api|access|secret|private|client|signing|webhook|master|encryption|auth|refresh|id|bearer|oauth|session|csrf)[_-]?(?:key|secret|token|id)|password|passwd|passphrase|passcode|pwd|secret|apikey|token|authorization|credential)['"]?[ \t]*[:=][ \t]*(?:"(?:[^"\\\r\n]|\\.){1,512}"|'(?:[^'\\\r\n]|\\.){1,512}'|[^\s'",;}{)\]]{1,})/gi,
  /(?<![А-Яа-яЁёA-Za-z0-9_])(?:пароль|пароли|одноразовый\s+пароль|логин|имя\s+пользователя|закрытый\s+ключ|открытый\s+ключ|приватный\s+ключ|секретный\s+ключ|отпечаток)[ \t]*[:=][ \t]*[^\s"',;}{)\]]{1,}/gi,
  /\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{24,}(?:\s+\S+)?/g,
  /\b(?:AAAAC3NzaC1lZDI1NTE5|AAAAB3NzaC1yc2E|AAAAE2VjZHNhLXNoYTItbmlzdHA|b3BlbnNzaC1rZXktdjE|MIIE[A-Za-z0-9+/]{12}|MIIC[A-Za-z0-9+/]{12})[A-Za-z0-9+/=]{12,}/g,
  /\bSHA256:[A-Za-z0-9+/=_-]{24,}/g,
  /\bMD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}\b/g,
  /(?<![0-9])\d{3}\s*[•·]\s*\d{3}(?:\s+\d{1,2})?(?![0-9])/g,
  /\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bwhsec_[A-Za-z0-9+/=_-]{12,160}\b/g,
  /\b(?:sk|pk|rk)[-_](?:live_|test_|ant-|proj-)?[A-Za-z0-9_-]{12,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /[a-z0-9._%+-]{1,64}@(?!2x\.(?:png|jpg)\b)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,6}/gi,
  /(?<![0-9.])(?!127\.0\.0\.1(?![0-9.]))(?!0\.0\.0\.0(?![0-9.]))(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![0-9.])/g
];

function _normalizeKey(k) {
  return String(k).replace(INVISIBLE_FORMAT_RE, "").normalize("NFKC").trim().toLowerCase().replace(/[\s.-]+/g, "_");
}

function _redactUrlQueryParams(text) {
  return text.replace(URL_QUERY_PAIR_RE, (full, sep, kv, val) => {
    let rawKey = kv.slice(0, -1);
    try { rawKey = decodeURIComponent(rawKey); } catch { /* keep raw */ }
    const norm = _normalizeKey(rawKey);
    if (SENSITIVE_QUERY_KEYS.has(norm) && val !== "[REDACTED_SECRET]") {
      return `${sep}${kv}[REDACTED_SECRET]`;
    }
    return full;
  });
}

export function redactSecrets(raw) {
  if (typeof raw !== "string" || raw.length === 0) return "";
  // Council P1 Fix: Fail-closed on inputs exceeding 512 KiB instead of silently dropping/truncating secrets!
  if (raw.length > MAX_DLP_INPUT_CHARS) {
    return "[REDACTED_OVERSIZED_PAYLOAD_EXCEEDS_512KB_CAP]";
  }
  const bounded = raw.replace(INVISIBLE_FORMAT_RE, "");
  const lines = bounded.split(/\r?\n/);
  const out = [];
  let rem = 0;
  for (const ln of lines) {
    const t = ln.trim();
    if (t.length > 0 && t.length <= 44 && STANDALONE_LABEL_RE.test(t)) {
      out.push(ln);
      rem = MULTI_KEY_LABEL_RE.test(t) ? 4 : 1;
      continue;
    }
    if (rem > 0 && t.length > 0) {
      // Council P0 Fix: NEVER exempt URL-shaped lines under a credential label (remove isPlainBenignUrl bypass!)
      rem -= 1;
      out.push("[REDACTED_SECRET]");
      continue;
    }
    out.push(ln);
  }
  let res = _redactUrlQueryParams(out.join("\n"));
  for (const re of SECRET_PATTERNS) {
    res = res.replace(re, "[REDACTED_SECRET]");
  }
  return res;
}

export function isStrictLoopbackHost(host) {
  return host === "127.0.0.1" || host === "::1" || host === "[::1]";
}
