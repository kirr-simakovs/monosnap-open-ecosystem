// Copyright (c) 2026 Kirr Simakovs / FractalOps.ai (https://fractalops.ai) & Monosnap.ai (https://monosnap.ai). All Rights Reserved.
// Council-Hardened Zero-Trust EN + RU DLP Redactor (Build 283 / Phase 108 Critique-to-CI)

export const MAX_DLP_INPUT_CHARS = 524_288; // 512 KB ReDoS safety cap

const STANDALONE_LABEL_RE = /^[\s•\-*·:>[\]]*(?:password|passwd|pwd|passphrase|passcode|one[-\s]?time\s*password|login|username|secret|api\s*key|private\s*key|public\s*key|ssh(?:[-\s]?key)?|fingerprint|otp|totp|url[-\s]?address|ip[-\s]?address|пароль|пароли|одноразовый\s*пароль|логин|имя\s*пользователя|имя|закрытый\s*ключ|открытый\s*ключ|приватный\s*ключ|публичный\s*ключ|секретный\s*ключ|ssh[-\s]*ключ|отпечаток|url[-\s]?адрес|ip[-\s]?адрес)[:=\s]*$/i;
const MULTI_KEY_LABEL_RE = /(?:private\s*key|public\s*key|ssh[-\s]*key|закрытый\s*ключ|открытый\s*ключ|приватный\s*ключ|публичный\s*ключ|секретный\s*ключ|ssh[-\s]*ключ|отпечаток)/i;
const URL_WITH_CREDS_RE = /(?:https?|ftp|sftp):\/\/[^\s/@"']+:[^\s/@"']+@/i;
const URL_SECRET_PARAM_RE = /([?&](?:token|api_?key|secret|password|passwd|auth|key)=)([^&\s"']+)/gi;

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]{1,48}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]{1,32768}?-----END [A-Z0-9 ]{1,48}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g,
  /-----BEGIN [A-Z0-9 ]{1,48}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----(?:[\r\n]+[A-Za-z0-9+/=: ,-]{1,128}){1,64}/g,
  /(?:https?|ftp|sftp):\/\/[^\s/@"']{1,128}:[^\s/@"']{1,128}@[^\s"']*/gi,
  /\b(?:password|passwd|pwd|passphrase|passcode|secret|client_secret|access_token|refresh_token|api_?key|private_?key|token)\s*[:=]\s*(?:"[^"\r\n]{1,256}"|'[^'\r\n]{1,256}'|[^\s"',;}{)\]]{2,})/gi,
  /(?<![А-Яа-яЁёA-Za-z0-9_])(?:пароль|пароли|одноразовый\s+пароль|логин|имя\s+пользователя|закрытый\s+ключ|открытый\s+ключ|приватный\s+ключ|секретный\s+ключ|отпечаток)\s*[:=]\s*[^\s"',;}{)\]]{2,}/gi,
  /\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{24,}(?:\s+\S+)?/g,
  /\b(?:AAAAC3NzaC1lZDI1NTE5|AAAAB3NzaC1yc2E|AAAAE2VjZHNhLXNoYTItbmlzdHA|b3BlbnNzaC1rZXktdjE|MIIE[A-Za-z0-9+/]{12}|MIIC[A-Za-z0-9+/]{12})[A-Za-z0-9+/=]{12,}/g,
  /\bSHA256:[A-Za-z0-9+/=_-]{24,}/g,
  /\bMD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}\b/g,
  /(?<![0-9])\d{3}\s*[•·]\s*\d{3}(?:\s+\d{1,2})?(?![0-9])/g,
  /\bBearer\s+[A-Za-z0-9._\-]{12,}/gi,
  /\b(?:sk|pk|rk)[-_](?:live_|test_|ant-|proj-)?[A-Za-z0-9_-]{12,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /[a-z0-9._%+-]{1,64}@(?!2x\.(?:png|jpg)\b)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,6}/gi,
  /(?<![0-9.])(?!127\.0\.0\.1(?![0-9.]))(?!0\.0\.0\.0(?![0-9.]))(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![0-9.])/g
];

export function redactSecrets(raw) {
  if (typeof raw !== "string" || raw.length === 0) return "";
  const bounded = raw.length > MAX_DLP_INPUT_CHARS ? raw.slice(0, MAX_DLP_INPUT_CHARS) : raw;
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
      // Council P0 fix: NEVER exempt URLs containing credentials or query tokens!
      const isPlainBenignUrl = /^https?:\/\/[^\s@?]+$/i.test(t) && !URL_WITH_CREDS_RE.test(t);
      if (isPlainBenignUrl) {
        rem = 0;
      } else {
        rem -= 1;
        out.push("[REDACTED_SECRET]");
        continue;
      }
    }
    out.push(ln);
  }
  let res = out.join("\n").replace(URL_SECRET_PARAM_RE, "$1[REDACTED_SECRET]");
  for (const re of SECRET_PATTERNS) {
    res = res.replace(re, "[REDACTED_SECRET]");
  }
  return res;
}

export function isStrictLoopbackHost(host) {
  return host === "127.0.0.1" || host === "::1" || host === "[::1]";
}
