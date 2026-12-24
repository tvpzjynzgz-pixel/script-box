import {
  clearSessionCookie,
  daysFromNow,
  error,
  hashPassword,
  isValidEmail,
  json,
  nowIso,
  publicUser,
  randomToken,
  readCookie,
  sessionCookie,
  sha256Hex,
  storedIterations,
  verifyPassword,
  DUMMY_PASSWORD_HASH,
  PBKDF2_ITERATIONS,
  SESSION_COOKIE,
  SESSION_DAYS,
} from "../_lib/core.js";

export const MAX_BODY_BYTES = 16384;
export const MAX_PASSWORD_LENGTH = 128;

// Reads the body as a stream and aborts as soon as the limit is exceeded, so
// a missing or understated Content-Length cannot bypass the cap and an
// oversized body is never fully buffered.
async function readJson(request) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BODY_BYTES) return { __tooLarge: true };
  if (!request.body) return null;
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel().catch(() => {});
      return { __tooLarge: true };
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(merged));
  } catch {
    return null;
  }
}

function bodyTooLarge(body) {
  return Boolean(body && body.__tooLarge);
}

// CSRF protection for mutations:
// - Origin is required and must exactly match this origin. A missing Origin
//   is rejected, including for the setup endpoint.
// - Sec-Fetch-Site is required and must be exactly same-origin.
// - A custom header is required; cross-site forms cannot set one, and
//   cross-site fetch with one triggers a CORS preflight we never approve.
function checkMutation(request) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    if (new URL(origin).origin !== new URL(request.url).origin) return false;
  } catch {
    return false;
  }
  // Sec-Fetch-Site is required and only same-origin is allowed. Missing,
  // same-site, none, and cross-site are all rejected.
  if (request.headers.get("sec-fetch-site") !== "same-origin") return false;
  if (request.headers.get("x-app-request") !== "1") return false;
  return true;
}

const LOGIN_WINDOW_MINUTES = 15;
const LOGIN_MAX_FAILURES = 5; // per email + IP
const LOGIN_MAX_FAILURES_PER_IP = 20; // per IP, all emails
const LOGIN_DELAY_THRESHOLD = 20; // per email, all IPs: delay, never hard-block

async function clientIpHash(request) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  return sha256Hex(ip);
}

// Hard blocks apply per email+IP and per IP only. A per-email hard block
// across all IPs would let a third party lock the real owner out, so the
// email-wide counter only adds a progressive delay (tarpit) instead: guessing
// slows down, but the legitimate user can always still log in.
//
// The attempt is reserved atomically BEFORE password verification: a single
// INSERT ... SELECT ... WHERE statement records the attempt only if both
// hard-block counters are still below their limits. SQLite/D1 executes the
// statement atomically, so parallel requests cannot all pass a separate
// counter check and then race past the limit — in-flight attempts already
// count. The reservation row doubles as the failure record if verification
// fails, so a failed login still writes exactly one row and a blocked
// attempt writes nothing. On success, clearLoginFailures deletes the
// attempt's own reservation row by its unique reservation ID, plus failure
// rows strictly older than the reservation. Rows sharing the reservation's
// exact millisecond are kept: at that granularity a concurrent attacker's
// reservation cannot be told apart from a just-past failure, and deleting
// by timestamp alone (created_at <= reservation time) would erase parallel
// reservations made in the same millisecond. Kept rows simply age out of
// the 15-minute window, and a later successful login clears them once they
// are strictly older than its reservation.
async function reserveLoginAttempt(request, env, email) {
  const since = new Date(Date.now() - LOGIN_WINDOW_MINUTES * 60000).toISOString();
  const ipHash = await clientIpHash(request);
  const id = crypto.randomUUID();
  const createdAt = nowIso();
  const result = await env.DB.prepare(
    `INSERT INTO login_attempts (id, email, ip_hash, success, created_at)
     SELECT ?, ?, ?, 0, ?
     WHERE (SELECT COUNT(*) FROM login_attempts
             WHERE success = 0 AND created_at > ? AND email = ? AND ip_hash = ?)
             < ${LOGIN_MAX_FAILURES}
       AND (SELECT COUNT(*) FROM login_attempts
             WHERE success = 0 AND created_at > ? AND ip_hash = ?)
             < ${LOGIN_MAX_FAILURES_PER_IP}`,
  ).bind(id, email, ipHash, createdAt,
    since, email, ipHash, since, ipHash).run();
  if (!result.meta || result.meta.changes !== 1) return null;
  // Delay is computed after reserving, counting this attempt, so a parallel
  // distributed burst sees a growing email-wide count instead of every
  // request observing the same pre-burst counter.
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS by_email FROM login_attempts
     WHERE success = 0 AND created_at > ? AND email = ?`,
  ).bind(since, email).first();
  const excess = Math.max(0, (row.by_email || 0) - LOGIN_DELAY_THRESHOLD + 1);
  return { id, createdAt, delayMs: Math.min(excess * 100, 1000) };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Cleanup of old rows runs only occasionally, not on every attempt.
async function maybeCleanupLoginAttempts(env) {
  if (Math.random() < 0.02) {
    const cutoff = new Date(Date.now() - 86400000).toISOString();
    await env.DB.prepare("DELETE FROM login_attempts WHERE created_at < ?").bind(cutoff).run();
  }
}

// Deletes exactly: (a) this attempt's own reservation row, identified by
// its unique ID, and (b) failure rows strictly older than the reservation.
// Other rows from the same millisecond are deliberately kept (see the
// reservation comment above), so a successful login can never erase a
// parallel reservation that happens to share its timestamp.
async function clearLoginFailures(env, email, reservation) {
  await env.DB.prepare(
    `DELETE FROM login_attempts
     WHERE email = ? AND success = 0 AND (id = ? OR created_at < ?)`,
  ).bind(email, reservation.id, reservation.createdAt).run();
}

async function currentUser(request, env) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'active'`,
  ).bind(tokenHash, nowIso()).first();
  return row || null;
}

async function startSession(request, env, user) {
  const token = randomToken(32);
  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
  ).bind(crypto.randomUUID(), user.id, await sha256Hex(token), daysFromNow(SESSION_DAYS), nowIso()).run();
  await env.DB.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").bind(nowIso(), user.id).run();
  return json({ user: publicUser(user) }, 200, { "set-cookie": sessionCookie(token, request) });
}

function validateCredentials(body) {
  if (!body || !isValidEmail(body.email)) return "メールアドレスの形式が正しくありません";
  if (typeof body.password !== "string" || body.password.length < 10) {
    return "パスワードは10文字以上にしてください";
  }
  if (body.password.length > MAX_PASSWORD_LENGTH) {
    return `パスワードは${MAX_PASSWORD_LENGTH}文字以内にしてください`;
  }
  return null;
}

async function createUser(env, { email, password, displayName, role }) {
  const user = {
    id: crypto.randomUUID(),
    email: email.toLowerCase(),
    password_hash: await hashPassword(password),
    display_name: (displayName || "メンバー").slice(0, 50),
    role,
    status: "active",
    last_seen_at: nowIso(),
  };
  await env.DB.prepare(
    `INSERT INTO users (id, email, password_hash, display_name, role, status, last_seen_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(user.id, user.email, user.password_hash, user.display_name, user.role, user.status,
    user.last_seen_at, nowIso(), nowIso()).run();
  return user;
}

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, "") || "/";
  const method = request.method;

  if (!env.DB) return error("データベースが未設定です", 503);
  if (method !== "GET" && !checkMutation(request)) return error("不正なリクエストです", 403);

  if (method === "GET" && path === "/setup-status") {
    const claim = await env.DB.prepare(
      "SELECT value FROM app_state WHERE key = 'setup_done'",
    ).first();
    return json({ needs_setup: !claim });
  }

  // First-admin bootstrap. Requires the SETUP_TOKEN secret. The setup claim is
  // inserted atomically (primary-key conflict loses), so concurrent setup
  // requests cannot both create an admin.
  if (method === "POST" && path === "/setup") {
    if (!env.SETUP_TOKEN || request.headers.get("x-setup-token") !== env.SETUP_TOKEN) {
      return error("セットアップトークンが正しくありません", 403);
    }
    const body = await readJson(request);
    if (bodyTooLarge(body)) return error("リクエストが大きすぎます", 413);
    const invalid = validateCredentials(body);
    if (invalid) return error(invalid);
    let claim;
    try {
      claim = await env.DB.prepare(
        "INSERT INTO app_state (key, value, created_at) VALUES ('setup_done', '1', ?)",
      ).bind(nowIso()).run();
    } catch {
      return error("すでに初期設定済みです", 409);
    }
    if (!claim.meta || claim.meta.changes !== 1) {
      return error("すでに初期設定済みです", 409);
    }
    let user;
    try {
      user = await createUser(env, { ...body, displayName: body.display_name, role: "admin" });
    } catch (err) {
      await env.DB.prepare("DELETE FROM app_state WHERE key = 'setup_done'").run();
      throw err;
    }
    return startSession(request, env, user);
  }

  if (method === "POST" && path === "/register") {
    const body = await readJson(request);
    if (bodyTooLarge(body)) return error("リクエストが大きすぎます", 413);
    const invalid = validateCredentials(body);
    if (invalid) return error(invalid);
    if (!body.invite_code) return error("招待コードが必要です");
    const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?")
      .bind(body.email.toLowerCase()).first();
    if (existing) return error("このメールアドレスは登録済みです", 409);
    // Claim the invite atomically: only one concurrent registration can win.
    const codeHash = await sha256Hex(String(body.invite_code));
    const claim = await env.DB.prepare(
      `UPDATE invites SET used_at = ?
       WHERE code_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
    ).bind(nowIso(), codeHash, nowIso()).run();
    if (!claim.meta || claim.meta.changes !== 1) {
      return error("招待コードが無効か、期限切れです", 403);
    }
    let user;
    try {
      user = await createUser(env, { ...body, displayName: body.display_name, role: "member" });
    } catch (err) {
      // Roll the claim back so the invite is not burned by a failed signup.
      await env.DB.prepare("UPDATE invites SET used_at = NULL WHERE code_hash = ?")
        .bind(codeHash).run();
      throw err;
    }
    await env.DB.prepare("UPDATE invites SET used_by = ? WHERE code_hash = ?")
      .bind(user.id, codeHash).run();
    return startSession(request, env, user);
  }

  if (method === "POST" && path === "/login") {
    const body = await readJson(request);
    if (bodyTooLarge(body)) return error("リクエストが大きすぎます", 413);
    if (!body || !isValidEmail(body.email) || typeof body.password !== "string") {
      return error("メールアドレスかパスワードが正しくありません", 401);
    }
    if (typeof body.password === "string" && body.password.length > MAX_PASSWORD_LENGTH) {
      return error("メールアドレスかパスワードが正しくありません", 401);
    }
    const email = body.email.toLowerCase();
    // Reserve the attempt atomically before verifying. Blocked attempts get
    // 429 without a verification; the counters are keyed by the submitted
    // email whether or not the account exists, so this does not reveal
    // registration either.
    const reservation = await reserveLoginAttempt(request, env, email);
    if (!reservation) {
      return json(
        { error: "ログイン試行が多すぎます。しばらく待ってから再試行してください" },
        429,
        { "retry-after": String(LOGIN_WINDOW_MINUTES * 60) },
      );
    }
    if (reservation.delayMs > 0) await sleep(reservation.delayMs);
    const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?")
      .bind(email).first();
    // Always run a full password verification: against the real hash when
    // the account exists (including disabled accounts), otherwise against a
    // dummy hash with identical parameters, so response time does not reveal
    // whether the email is registered.
    const usableHash = user && storedIterations(user.password_hash) > 0
      ? user.password_hash
      : DUMMY_PASSWORD_HASH;
    const passwordOk = await verifyPassword(body.password, usableHash);
    if (!passwordOk && usableHash !== DUMMY_PASSWORD_HASH
      && storedIterations(usableHash) < PBKDF2_ITERATIONS) {
      // Legacy hashes verify faster; top up with a dummy verification so a
      // failed attempt takes about as long as for a current hash.
      await verifyPassword(body.password, DUMMY_PASSWORD_HASH);
    }
    if (!user || user.status !== "active" || !passwordOk) {
      // The reservation row remains as the failure record.
      await maybeCleanupLoginAttempts(env);
      return error("メールアドレスかパスワードが正しくありません", 401);
    }
    await clearLoginFailures(env, email, reservation);
    // Transparently upgrade older hashes to the current iteration count.
    if (storedIterations(user.password_hash) < PBKDF2_ITERATIONS) {
      await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(await hashPassword(body.password), user.id).run();
    }
    return startSession(request, env, user);
  }

  if (method === "POST" && path === "/logout") {
    const token = readCookie(request, SESSION_COOKIE);
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
    }
    return json({ ok: true }, 200, { "set-cookie": clearSessionCookie(request) });
  }

  const user = await currentUser(request, env);
  if (!user) return error("ログインが必要です", 401);

  if (method === "GET" && path === "/me") {
    const lastSeen = user.last_seen_at ? Date.parse(user.last_seen_at) : 0;
    if (Date.now() - lastSeen > 5 * 60000) {
      await env.DB.prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").bind(nowIso(), user.id).run();
    }
    return json({ user: publicUser(user) });
  }

  if (path === "/invites" && method === "POST") {
    if (user.role !== "admin") return error("管理者のみ招待できます", 403);
    const parsed = await readJson(request);
    if (bodyTooLarge(parsed)) return error("リクエストが大きすぎます", 413);
    const body = parsed || {};
    const days = Math.min(Math.max(Number(body.expires_days) || 7, 1), 30);
    const code = randomToken(24);
    const invite = {
      id: crypto.randomUUID(),
      expires_at: daysFromNow(days),
      created_at: nowIso(),
    };
    await env.DB.prepare(
      "INSERT INTO invites (id, code_hash, created_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(invite.id, await sha256Hex(code), user.id, invite.expires_at, invite.created_at).run();
    // The plaintext code is returned once and never stored.
    return json({ invite: { ...invite, code } }, 201);
  }

  if (path === "/invites" && method === "GET") {
    if (user.role !== "admin") return error("管理者のみ確認できます", 403);
    const rows = await env.DB.prepare(
      "SELECT id, expires_at, used_at, revoked_at, created_at FROM invites ORDER BY created_at DESC LIMIT 50",
    ).all();
    return json({ invites: rows.results });
  }

  const inviteMatch = path.match(/^\/invites\/([^/]+)$/);
  if (inviteMatch && method === "DELETE") {
    if (user.role !== "admin") return error("管理者のみ無効化できます", 403);
    await env.DB.prepare("UPDATE invites SET revoked_at = ? WHERE id = ? AND used_at IS NULL")
      .bind(nowIso(), inviteMatch[1]).run();
    return json({ ok: true });
  }

  if (method === "POST" && path === "/admin/hash-benchmark") {
    if (user.role !== "admin") return error("管理者のみ実行できます", 403);
    const started = Date.now();
    await hashPassword("benchmark-password-not-a-real-secret");
    return json({ hash_ms: Date.now() - started, iterations: PBKDF2_ITERATIONS });
  }

  const memberMatch = path.match(/^\/members\/([^/]+)\/(disable|enable)$/);
  if (memberMatch && method === "POST") {
    if (user.role !== "admin") return error("管理者のみ操作できます", 403);
    const targetId = memberMatch[1];
    if (targetId === user.id) return error("自分自身は停止できません", 400);
    const status = memberMatch[2] === "disable" ? "disabled" : "active";
    const result = await env.DB.prepare(
      "UPDATE users SET status = ?, updated_at = ? WHERE id = ?",
    ).bind(status, nowIso(), targetId).run();
    if (!result.meta || result.meta.changes !== 1) return error("メンバーが見つかりません", 404);
    if (status === "disabled") {
      await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(targetId).run();
    }
    return json({ ok: true, status });
  }

  if (path === "/scripts" && method === "GET") {
    const q = (url.searchParams.get("q") || "").trim();
    const genre = (url.searchParams.get("genre") || "").trim();
    const castCount = url.searchParams.get("cast_count");
    const conditions = ["(s.status = 'published' OR s.author_id = ?)"];
    const binds = [user.id];
    if (q) {
      conditions.push("s.title LIKE ?");
      binds.push(`%${q}%`);
    }
    if (genre) {
      conditions.push("s.genre = ?");
      binds.push(genre);
    }
    if (castCount) {
      conditions.push("s.cast_count = ?");
      binds.push(Number(castCount));
    }
    const rows = await env.DB.prepare(
      `SELECT s.id, s.title, s.genre, s.cast_count, s.status, s.updated_at,
              u.display_name AS author_name
       FROM scripts s JOIN users u ON u.id = s.author_id
       WHERE ${conditions.join(" AND ")}
       ORDER BY s.updated_at DESC LIMIT 100`,
    ).bind(...binds).all();
    return json({ scripts: rows.results });
  }

  if (path === "/scripts" && method === "POST") {
    const body = await readJson(request);
    if (bodyTooLarge(body)) return error("リクエストが大きすぎます", 413);
    if (!body || !String(body.title || "").trim()) return error("題名が必要です");
    const status = body.status === "published" ? "published" : "draft";
    const script = {
      id: crypto.randomUUID(),
      title: String(body.title).trim().slice(0, 200),
      genre: String(body.genre || "").trim().slice(0, 50),
      cast_count: Math.max(0, Math.min(Number(body.cast_count) || 0, 999)),
      status,
      updated_at: nowIso(),
    };
    await env.DB.prepare(
      `INSERT INTO scripts (id, author_id, title, genre, cast_count, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(script.id, user.id, script.title, script.genre, script.cast_count, script.status,
      nowIso(), script.updated_at).run();
    return json({ script }, 201);
  }

  return error("見つかりません", 404);
}

export async function onRequest(context) {
  return handleRequest(context.request, context.env);
}
