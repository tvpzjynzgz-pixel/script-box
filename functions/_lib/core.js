// Shared helpers for Pages Functions. No secrets are stored in this file.

export const SESSION_COOKIE = "session";
export const SESSION_DAYS = 30;
// INTERIM, NON-STANDARD construction. OWASP recommends a single
// PBKDF2-HMAC-SHA256 with 600,000 iterations, but Cloudflare Workers (workerd)
// caps one WebCrypto PBKDF2 call at 100,000. Chaining six stages reaches the
// same total iteration count, but it is NOT the standard single PBKDF2 and
// must not be treated as equivalent. Before production data is stored, either
// adopt a standard, vetted password KDF (or a passwordless scheme such as
// Cloudflare Access) or obtain a cryptographic design review of this chain.
// See docs/architecture.md.
export const PBKDF2_ITERATIONS = 600000;
export const PBKDF2_STAGE_MAX = 100000;
export const SALT_BYTES = 16;
export const HASH_BYTES = 32;
// Fixed dummy hash with the same algorithm/iteration parameters as a real
// current hash (all-zero salt and hash). Login verifies against this when
// the account does not exist, so response time does not reveal whether an
// email is registered. No password can realistically match it.
export const DUMMY_PASSWORD_HASH =
  `pbkdf2-sha256-chain$${PBKDF2_ITERATIONS}$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`;

const encoder = new TextEncoder();

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

export function error(message, status = 400) {
  return json({ error: message }, status);
}

export function randomToken(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64Url(buf);
}

export function base64Url(buf) {
  let binary = "";
  for (const byte of buf) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function fromBase64Url(text) {
  const padded = text.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function hashPassword(password) {
  const salt = new Uint8Array(SALT_BYTES);
  crypto.getRandomValues(salt);
  const hash = await deriveChained(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256-chain$${PBKDF2_ITERATIONS}$${base64Url(salt)}$${base64Url(hash)}`;
}

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

function decodeStrict(text, expectedBytes) {
  if (typeof text !== "string" || !BASE64URL_RE.test(text)) return null;
  let bytes;
  try {
    bytes = fromBase64Url(text);
  } catch {
    return null;
  }
  if (bytes.length !== expectedBytes) return null;
  // Reject non-canonical encodings (e.g. padded or aliased forms).
  if (base64Url(bytes) !== text) return null;
  return bytes;
}

export async function verifyPassword(password, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4) return false;
  const [algorithm, iterationText, saltText, hashText] = parts;
  if (!/^\d+$/.test(iterationText)) return false;
  const iterations = Number(iterationText);
  const salt = decodeStrict(saltText, SALT_BYTES);
  const expected = decodeStrict(hashText, HASH_BYTES);
  if (!salt || !expected) return false;

  let actual;
  if (algorithm === "pbkdf2-sha256-chain") {
    if (iterations < PBKDF2_STAGE_MAX || iterations > PBKDF2_ITERATIONS) return false;
    actual = await deriveChained(password, salt, iterations);
  } else if (algorithm === "pbkdf2-sha256") {
    // Legacy single-stage hashes, accepted only so login can rehash them.
    if (iterations < 1 || iterations > PBKDF2_STAGE_MAX) return false;
    actual = await derive(password, salt, iterations);
  } else {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
  return diff === 0;
}

export function storedIterations(stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 4 || !/^\d+$/.test(parts[1])) return 0;
  return Number(parts[1]);
}

async function deriveChained(password, salt, totalIterations) {
  let input = password;
  let remaining = totalIterations;
  let output = null;
  while (remaining > 0) {
    const stage = Math.min(remaining, PBKDF2_STAGE_MAX);
    output = await derive(input, salt, stage);
    input = output;
    remaining -= stage;
  }
  return output;
}

async function derive(password, salt, iterations) {
  const material = typeof password === "string" ? encoder.encode(password) : password;
  const key = await crypto.subtle.importKey("raw", material, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    HASH_BYTES * 8,
  );
  return new Uint8Array(bits);
}

export function sessionCookie(token, request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}`;
}

export function clearSessionCookie(request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
}

export function readCookie(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

export function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    display_name: user.display_name,
    role: user.role,
    status: user.status,
    last_seen_at: user.last_seen_at,
  };
}

export function isValidEmail(email) {
  return typeof email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

export function nowIso() {
  return new Date().toISOString();
}

export function daysFromNow(days) {
  return new Date(Date.now() + days * 86400000).toISOString();
}
