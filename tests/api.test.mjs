import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

import { handleRequest } from "../functions/api/[[path]].js";

// Minimal D1-compatible adapter over node:sqlite for local tests.
function fakeD1() {
  const db = new DatabaseSync(":memory:");
  for (const file of ["0001_init.sql", "0002_login_attempts.sql", "0003_app_state.sql"]) {
    db.exec(readFileSync(new URL(`../migrations/${file}`, import.meta.url), "utf8"));
  }
  return {
    _db: db,
    prepare(sql) {
      const statement = db.prepare(sql);
      let binds = [];
      return {
        bind(...values) {
          binds = values;
          return this;
        },
        async first() {
          return statement.get(...binds) ?? null;
        },
        async all() {
          return { results: statement.all(...binds) };
        },
        async run() {
          const result = statement.run(...binds);
          return { success: true, meta: { changes: Number(result.changes) } };
        },
      };
    },
  };
}

function request(path, { method = "GET", body, cookie, headers = {} } = {}) {
  return new Request(`https://example.test${path}`, {
    method,
    headers: {
      "content-type": "application/json",
      "x-app-request": "1",
      origin: "https://example.test",
      "sec-fetch-site": "same-origin",
      ...(cookie ? { cookie } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
}

function sessionCookie(response) {
  const header = response.headers.get("set-cookie") || "";
  return header.split(";")[0];
}

test("invite-only flow: setup, invite, register, login, script list visibility", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };

  // Unauthenticated access is rejected.
  let res = await handleRequest(request("/api/scripts"), env);
  assert.equal(res.status, 401);

  // Setup requires the token, then creates the first admin.
  res = await handleRequest(request("/api/setup", {
    method: "POST",
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 403);

  res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1", display_name: "管理者" },
  }), env);
  assert.equal(res.status, 200);
  const adminCookie = sessionCookie(res);
  assert.match(adminCookie, /^session=/);

  // Setup cannot run twice.
  res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "second@example.com", password: "second-password-1" },
  }), env);
  assert.equal(res.status, 409);

  // Registration without a valid invite is rejected.
  res = await handleRequest(request("/api/register", {
    method: "POST",
    body: { invite_code: "wrong", email: "member@example.com", password: "member-password-1" },
  }), env);
  assert.equal(res.status, 403);

  // Admin issues an invite; the member registers with it exactly once.
  res = await handleRequest(request("/api/invites", {
    method: "POST", cookie: adminCookie, body: { expires_days: 7 },
  }), env);
  assert.equal(res.status, 201);
  const { invite } = await res.json();

  res = await handleRequest(request("/api/register", {
    method: "POST",
    body: {
      invite_code: invite.code,
      email: "member@example.com",
      password: "member-password-1",
      display_name: "メンバーA",
    },
  }), env);
  assert.equal(res.status, 200);
  const memberCookie = sessionCookie(res);

  res = await handleRequest(request("/api/register", {
    method: "POST",
    body: { invite_code: invite.code, email: "other@example.com", password: "other-password-1" },
  }), env);
  assert.equal(res.status, 403);

  // Members cannot issue invites.
  res = await handleRequest(request("/api/invites", {
    method: "POST", cookie: memberCookie, body: {},
  }), env);
  assert.equal(res.status, 403);

  // Drafts are visible only to the author; published scripts to all members.
  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: memberCookie,
    body: { title: "下書き台本", genre: "コメディ", cast_count: 3, status: "draft" },
  }), env);
  assert.equal(res.status, 201);

  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: memberCookie,
    body: { title: "公開台本", genre: "ドラマ", cast_count: 2, status: "published" },
  }), env);
  assert.equal(res.status, 201);

  res = await handleRequest(request("/api/scripts", { cookie: adminCookie }), env);
  let data = await res.json();
  assert.deepEqual(data.scripts.map((s) => s.title), ["公開台本"]);

  res = await handleRequest(request("/api/scripts?genre=コメディ", { cookie: memberCookie }), env);
  data = await res.json();
  assert.deepEqual(data.scripts.map((s) => s.title), ["下書き台本"]);

  // Wrong password is rejected; correct password logs in.
  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "member@example.com", password: "wrong-password" },
  }), env);
  assert.equal(res.status, 401);

  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "member@example.com", password: "member-password-1" },
  }), env);
  assert.equal(res.status, 200);
  const loginCookie = sessionCookie(res);

  res = await handleRequest(request("/api/me", { cookie: loginCookie }), env);
  data = await res.json();
  assert.equal(data.user.display_name, "メンバーA");
  assert.equal(data.user.email, undefined);
});


test("interim chained hashing totals 600k iterations (non-standard, see architecture doc)", async () => {
  const { hashPassword, verifyPassword, PBKDF2_ITERATIONS } =
    await import("../functions/_lib/core.js");
  assert.equal(PBKDF2_ITERATIONS, 600000);
  const stored = await hashPassword("correct horse battery");
  assert.match(stored, /^pbkdf2-sha256-chain\$600000\$/);
  assert.equal(await verifyPassword("correct horse battery", stored), true);
  assert.equal(await verifyPassword("wrong", stored), false);
});

test("login attempts are rate limited", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);

  for (let i = 0; i < 5; i++) {
    res = await handleRequest(request("/api/login", {
      method: "POST",
      body: { email: "admin@example.com", password: "wrong-password" },
    }), env);
    assert.equal(res.status, 401);
  }
  // Even the correct password is blocked during the window.
  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 429);
  assert.ok(res.headers.get("retry-after"));
});

test("an invite code cannot be used twice concurrently", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  const adminCookie = sessionCookie(res);

  res = await handleRequest(request("/api/invites", {
    method: "POST", cookie: adminCookie, body: {},
  }), env);
  const { invite } = await res.json();

  const attempts = await Promise.all([
    handleRequest(request("/api/register", {
      method: "POST",
      body: { invite_code: invite.code, email: "a@example.com", password: "member-password-1" },
    }), env),
    handleRequest(request("/api/register", {
      method: "POST",
      body: { invite_code: invite.code, email: "b@example.com", password: "member-password-1" },
    }), env),
  ]);
  assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 403]);
});

test("mutations require same-origin and the custom header (CSRF)", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  const adminCookie = sessionCookie(res);

  // Cross-site Origin is rejected even with a valid session.
  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: adminCookie,
    headers: { origin: "https://evil.example" },
    body: { title: "不正投稿", status: "published" },
  }), env);
  assert.equal(res.status, 403);

  // Missing custom header (as in a cross-site form post) is rejected.
  const noHeader = new Request("https://example.test/api/scripts", {
    method: "POST",
    headers: { "content-type": "application/json", cookie: adminCookie },
    body: JSON.stringify({ title: "不正投稿", status: "published" }),
  });
  res = await handleRequest(noHeader, env);
  assert.equal(res.status, 403);

  // Sec-Fetch-Site: cross-site is rejected.
  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: adminCookie,
    headers: { "sec-fetch-site": "cross-site" },
    body: { title: "不正投稿", status: "published" },
  }), env);
  assert.equal(res.status, 403);

  // A normal same-origin request still works.
  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: adminCookie,
    body: { title: "正規投稿", status: "published" },
  }), env);
  assert.equal(res.status, 201);
});


test("malformed stored hashes are rejected without throwing", async () => {
  const { verifyPassword, hashPassword } = await import("../functions/_lib/core.js");
  const good = await hashPassword("correct horse battery");
  const [algo, iter, salt, hash] = good.split("$");
  const cases = [
    "",
    "not-a-hash",
    `${algo}$${iter}$${salt}`, // missing part
    `${algo}$abc$${salt}$${hash}`, // non-numeric iterations
    `${algo}$99999999$${salt}$${hash}`, // iterations above cap
    `${algo}$${iter}$AAAA$${hash}`, // salt too short
    `${algo}$${iter}$${salt}$AAAA`, // hash too short
    `${algo}$${iter}$${salt.slice(0, -2)}!!$${hash}`, // invalid base64url
    `${algo}$${iter}$${salt}$${hash}=`, // padded encoding
    `argon2id$${iter}$${salt}$${hash}`, // unknown algorithm
    `pbkdf2-sha256$200000$${salt}$${hash}`, // legacy above stage cap
  ];
  for (const stored of cases) {
    assert.equal(await verifyPassword("correct horse battery", stored), false, stored);
  }
  assert.equal(await verifyPassword("correct horse battery", good), true);
});

test("mutations without Origin are rejected, including setup", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  const noOrigin = new Request("https://example.test/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json", "x-app-request": "1", "x-setup-token": "test-setup-token" },
    body: JSON.stringify({ email: "admin@example.com", password: "admin-password-1" }),
  });
  let res = await handleRequest(noOrigin, env);
  assert.equal(res.status, 403);

  // Same request with an exact Origin succeeds.
  res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
});

test("concurrent first-admin setup creates exactly one admin", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  const attempts = await Promise.all([
    handleRequest(request("/api/setup", {
      method: "POST",
      headers: { "x-setup-token": "test-setup-token" },
      body: { email: "a@example.com", password: "admin-password-1" },
    }), env),
    handleRequest(request("/api/setup", {
      method: "POST",
      headers: { "x-setup-token": "test-setup-token" },
      body: { email: "b@example.com", password: "admin-password-1" },
    }), env),
  ]);
  assert.deepEqual(attempts.map((r) => r.status).sort(), [200, 409]);
  const count = env.DB._db.prepare("SELECT COUNT(*) AS n FROM users").get();
  assert.equal(count.n, 1);
});

test("multi-IP attacks are delayed, not hard-blocked, and the owner can still log in", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);

  // 20 failures from 20 different IPs: no single IP hits its own limit.
  for (let i = 0; i < 20; i++) {
    res = await handleRequest(request("/api/login", {
      method: "POST",
      headers: { "cf-connecting-ip": `203.0.113.${i}` },
      body: { email: "admin@example.com", password: "wrong-password" },
    }), env);
    assert.equal(res.status, 401);
  }

  // A third party cannot lock the owner out: the correct password from a
  // fresh IP still succeeds (after a short progressive delay).
  const started = Date.now();
  res = await handleRequest(request("/api/login", {
    method: "POST",
    headers: { "cf-connecting-ip": "198.51.100.9" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
  assert.ok(Date.now() - started >= 90, "expected a progressive delay");

  // Success cleared the failure rows.
  const rows = env.DB._db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get().n;
  assert.equal(rows, 0);
});

test("successful login clears failure counters", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);

  for (let round = 0; round < 2; round++) {
    for (let i = 0; i < 4; i++) {
      res = await handleRequest(request("/api/login", {
        method: "POST",
        body: { email: "admin@example.com", password: "wrong-password" },
      }), env);
      assert.equal(res.status, 401);
    }
    res = await handleRequest(request("/api/login", {
      method: "POST",
      body: { email: "admin@example.com", password: "admin-password-1" },
    }), env);
    assert.equal(res.status, 200);
  }
});

test("admin can disable and re-enable a member; disabled member loses access", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  const adminCookie = sessionCookie(res);
  const admin = (await res.clone().json()).user;

  res = await handleRequest(request("/api/invites", {
    method: "POST", cookie: adminCookie, body: {},
  }), env);
  const { invite } = await res.json();
  res = await handleRequest(request("/api/register", {
    method: "POST",
    body: { invite_code: invite.code, email: "member@example.com", password: "member-password-1" },
  }), env);
  const memberCookie = sessionCookie(res);
  const member = (await res.clone().json()).user;

  // Members cannot disable anyone, and admins cannot disable themselves.
  res = await handleRequest(request(`/api/members/${admin.id}/disable`, {
    method: "POST", cookie: memberCookie, body: {},
  }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(request(`/api/members/${admin.id}/disable`, {
    method: "POST", cookie: adminCookie, body: {},
  }), env);
  assert.equal(res.status, 400);

  res = await handleRequest(request(`/api/members/${member.id}/disable`, {
    method: "POST", cookie: adminCookie, body: {},
  }), env);
  assert.equal(res.status, 200);

  // Existing session and fresh login are both rejected while disabled.
  res = await handleRequest(request("/api/me", { cookie: memberCookie }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "member@example.com", password: "member-password-1" },
  }), env);
  assert.equal(res.status, 401);

  res = await handleRequest(request(`/api/members/${member.id}/enable`, {
    method: "POST", cookie: adminCookie, body: {},
  }), env);
  assert.equal(res.status, 200);
  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "member@example.com", password: "member-password-1" },
  }), env);
  assert.equal(res.status, 200);
});


test("Sec-Fetch-Site is required and only same-origin is allowed", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
  const adminCookie = sessionCookie(res);

  for (const value of [undefined, "same-site", "none", "cross-site"]) {
    const headers = {
      "content-type": "application/json",
      "x-app-request": "1",
      origin: "https://example.test",
      cookie: adminCookie,
    };
    if (value !== undefined) headers["sec-fetch-site"] = value;
    const req = new Request("https://example.test/api/scripts", {
      method: "POST",
      headers,
      body: JSON.stringify({ title: "不正投稿", status: "published" }),
    });
    res = await handleRequest(req, env);
    assert.equal(res.status, 403, `sec-fetch-site=${value}`);
  }

  res = await handleRequest(request("/api/scripts", {
    method: "POST", cookie: adminCookie,
    body: { title: "正規投稿", status: "published" },
  }), env);
  assert.equal(res.status, 201);
});

test("oversized bodies and overlong passwords are rejected before hashing", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };

  // Body larger than the limit.
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1", pad: "x".repeat(20000) },
  }), env);
  assert.equal(res.status, 413);

  // Password longer than the maximum.
  res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "a".repeat(129) },
  }), env);
  assert.equal(res.status, 400);

  // Normal setup still works afterwards (claim was not burned).
  res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);

  // Overlong login passwords are rejected without a hash computation path.
  res = await handleRequest(request("/api/login", {
    method: "POST",
    body: { email: "admin@example.com", password: "a".repeat(5000) },
  }), env);
  assert.equal(res.status, 401);
});

test("/me updates last_seen_at at most every five minutes", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  const adminCookie = sessionCookie(res);
  const before = env.DB._db.prepare("SELECT last_seen_at FROM users").get().last_seen_at;

  res = await handleRequest(request("/api/me", { cookie: adminCookie }), env);
  assert.equal(res.status, 200);
  const after = env.DB._db.prepare("SELECT last_seen_at FROM users").get().last_seen_at;
  assert.equal(after, before);

  // Once the stored value is older than five minutes, /me refreshes it.
  const old = new Date(Date.now() - 10 * 60000).toISOString();
  env.DB._db.prepare("UPDATE users SET last_seen_at = ?").run(old);
  res = await handleRequest(request("/api/me", { cookie: adminCookie }), env);
  assert.equal(res.status, 200);
  const refreshed = env.DB._db.prepare("SELECT last_seen_at FROM users").get().last_seen_at;
  assert.ok(refreshed > old);
});

test("frontend api() merges default and per-call headers", async () => {
  const source = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
  // Per-call headers (e.g. x-setup-token) must not replace the defaults
  // (x-app-request), which previously made initial setup fail with 403.
  assert.match(source, /const \{ headers, \.\.\.rest \} = options;/);
  assert.match(source, /headers: \{ "content-type": "application\/json", "x-app-request": "1", \.\.\.\(headers \|\| \{\}\) \}/);
});


test("streaming body limit: missing/understated Content-Length and oversized streams get 413", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  const bigBody = JSON.stringify({
    email: "admin@example.com", password: "admin-password-1", pad: "x".repeat(20000),
  });
  const baseHeaders = {
    "content-type": "application/json",
    "x-app-request": "1",
    origin: "https://example.test",
    "sec-fetch-site": "same-origin",
    "x-setup-token": "test-setup-token",
  };

  function streamRequest(chunks, extraHeaders = {}) {
    const stream = new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
        controller.close();
      },
    });
    return new Request("https://example.test/api/setup", {
      method: "POST",
      headers: { ...baseHeaders, ...extraHeaders },
      body: stream,
      duplex: "half",
    });
  }

  // No Content-Length at all, oversized body in several chunks.
  let res = await handleRequest(streamRequest([bigBody.slice(0, 8000), bigBody.slice(8000)]), env);
  assert.equal(res.status, 413);

  // Understated Content-Length: header says 10, body is oversized.
  res = await handleRequest(streamRequest([bigBody], { "content-length": "10" }), env);
  assert.equal(res.status, 413);

  // Exactly at the limit is accepted (valid JSON padded to 16384 bytes).
  const skeleton = JSON.stringify({ email: "admin@example.com", password: "admin-password-1", pad: "" });
  const exact = JSON.stringify({
    email: "admin@example.com",
    password: "admin-password-1",
    pad: "x".repeat(16384 - skeleton.length),
  });
  assert.equal(new TextEncoder().encode(exact).length, 16384);
  res = await handleRequest(streamRequest([exact.slice(0, 8192), exact.slice(8192)]), env);
  assert.equal(res.status, 200);

  // One byte over the limit is rejected.
  const env2 = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  const over = JSON.stringify({
    email: "admin@example.com",
    password: "admin-password-1",
    pad: "x".repeat(16385 - skeleton.length),
  });
  res = await handleRequest(streamRequest([over]), env2);
  assert.equal(res.status, 413);
});


test("oversized stream triggers underlying source cancel()", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  let cancelled = false;
  let pulls = 0;
  const stream = new ReadableStream({
    pull(controller) {
      pulls += 1;
      // Endless 8KB chunks: only cancellation can stop this stream.
      controller.enqueue(new TextEncoder().encode("x".repeat(8192)));
    },
    cancel() {
      cancelled = true;
    },
  });
  const req = new Request("https://example.test/api/setup", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-app-request": "1",
      origin: "https://example.test",
      "sec-fetch-site": "same-origin",
      "x-setup-token": "test-setup-token",
    },
    body: stream,
    duplex: "half",
  });
  const res = await handleRequest(req, env);
  assert.equal(res.status, 413);
  assert.equal(cancelled, true);
  // The reader stopped shortly after crossing 16KB instead of draining.
  assert.ok(pulls <= 5, `expected few pulls, got ${pulls}`);
});

async function setupAdmin(env) {
  const res = await handleRequest(request("/api/setup", {
    method: "POST",
    headers: { "x-setup-token": "test-setup-token" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
  return res;
}

test("parallel login failures from one IP cannot race past the limit", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  await setupAdmin(env);

  // 20 simultaneous wrong-password attempts from the same IP. The attempt is
  // reserved atomically before verification, so only the first 5 may reach
  // password verification (401); the rest must be blocked (429).
  const attempts = await Promise.all(
    Array.from({ length: 20 }, () => handleRequest(request("/api/login", {
      method: "POST",
      headers: { "cf-connecting-ip": "203.0.113.50" },
      body: { email: "admin@example.com", password: "wrong-password" },
    }), env)),
  );
  const statuses = attempts.map((r) => r.status);
  assert.equal(statuses.filter((s) => s === 401).length, 5);
  assert.equal(statuses.filter((s) => s === 429).length, 15);
  // Blocked attempts wrote nothing; exactly the 5 reservations remain.
  const rows = env.DB._db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get().n;
  assert.equal(rows, 5);
});

test("parallel distributed failures are delayed, not hard-blocked, owner still logs in", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  await setupAdmin(env);

  // 25 simultaneous failures, each from a different IP: no email+IP or IP
  // limit is hit, so none may be hard-blocked (no owner lockout), but every
  // attempt is recorded atomically.
  const attempts = await Promise.all(
    Array.from({ length: 25 }, (_, i) => handleRequest(request("/api/login", {
      method: "POST",
      headers: { "cf-connecting-ip": `203.0.113.${i}` },
      body: { email: "admin@example.com", password: "wrong-password" },
    }), env)),
  );
  assert.ok(attempts.every((r) => r.status === 401));
  const rows = env.DB._db.prepare("SELECT COUNT(*) AS n FROM login_attempts").get().n;
  assert.equal(rows, 25);

  // The owner can still log in from a fresh IP (with the progressive delay).
  const started = Date.now();
  const res = await handleRequest(request("/api/login", {
    method: "POST",
    headers: { "cf-connecting-ip": "198.51.100.9" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
  assert.ok(Date.now() - started >= 90, "expected a progressive delay");
});

test("login timing does not reveal whether the account exists", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  await setupAdmin(env);
  // Disable the account directly to also cover the disabled branch.
  env.DB._db.prepare("UPDATE users SET status = 'disabled' WHERE email = 'admin@example.com'").run();

  let ipCounter = 0;
  async function timedLogin(email) {
    ipCounter += 1;
    const started = performance.now();
    const res = await handleRequest(request("/api/login", {
      method: "POST",
      headers: { "cf-connecting-ip": `203.0.113.${ipCounter}` },
      body: { email, password: "wrong-password" },
    }), env);
    assert.equal(res.status, 401);
    return performance.now() - started;
  }

  // Warm up both branches, then measure several rounds, alternating which
  // branch goes first so order effects (JIT, caching) do not bias one side.
  // Compare medians: both branches must run a full verification, so neither
  // median may be dramatically faster than the other. Distinct IPs keep the
  // rate limiter and progressive delay out of the measurement.
  //
  // NOTE: This is a local regression check only. It is NOT a proof of
  // constant-time behavior: it runs against an in-memory fake D1 on a
  // developer machine, with coarse thresholds, and cannot rule out smaller
  // timing differences or side channels in the real D1 / Workers
  // environment. Real-environment parallel/timing verification is still
  // outstanding (see PR #9).
  await timedLogin("nobody@example.com");
  await timedLogin("admin@example.com");
  const existingSamples = [];
  const missingSamples = [];
  for (let round = 0; round < 5; round += 1) {
    if (round % 2 === 0) {
      existingSamples.push(await timedLogin("admin@example.com"));
      missingSamples.push(await timedLogin("nobody@example.com"));
    } else {
      missingSamples.push(await timedLogin("nobody@example.com"));
      existingSamples.push(await timedLogin("admin@example.com"));
    }
  }
  const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
  const existingMs = median(existingSamples);
  const missingMs = median(missingSamples);
  assert.ok(missingMs >= existingMs * 0.5,
    `nonexistent account too fast: median ${missingMs}ms vs existing ${existingMs}ms`);
  assert.ok(existingMs >= missingMs * 0.5,
    `existing account too fast: median ${existingMs}ms vs nonexistent ${missingMs}ms`);
});

test("successful login does not clear reservations made after it started", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  await setupAdmin(env);

  // A failure row timestamped in the future stands in for a parallel attack
  // reservation made after the owner's login began.
  const future = new Date(Date.now() + 60000).toISOString();
  env.DB._db.prepare(
    "INSERT INTO login_attempts (id, email, ip_hash, success, created_at) VALUES (?, ?, ?, 0, ?)",
  ).run("future-row", "admin@example.com", "attacker-ip-hash", future);

  const res = await handleRequest(request("/api/login", {
    method: "POST",
    headers: { "cf-connecting-ip": "198.51.100.9" },
    body: { email: "admin@example.com", password: "admin-password-1" },
  }), env);
  assert.equal(res.status, 200);
  const rows = env.DB._db.prepare("SELECT id FROM login_attempts").all();
  assert.deepEqual(rows.map((r) => r.id), ["future-row"]);
});

test("successful login keeps other reservations from the same millisecond", async () => {
  const env = { DB: fakeD1(), SETUP_TOKEN: "test-setup-token" };
  await setupAdmin(env);

  // Freeze the clock so the owner's reservation and a parallel attacker's
  // reservation share the exact same millisecond timestamp. Deleting by
  // timestamp (created_at <= reservation time) would erase the attacker's
  // row; the reservation must be identified by its unique ID instead.
  const fixedMs = Date.now();
  const fixedIso = new Date(fixedMs).toISOString();
  const olderIso = new Date(fixedMs - 60000).toISOString();
  const insert = env.DB._db.prepare(
    "INSERT INTO login_attempts (id, email, ip_hash, success, created_at) VALUES (?, ?, ?, 0, ?)",
  );
  insert.run("older-failure", "admin@example.com", "old-ip-hash", olderIso);
  insert.run("same-ms-attacker", "admin@example.com", "attacker-ip-hash", fixedIso);

  const RealDate = Date;
  class FixedDate extends RealDate {
    constructor(...args) {
      super(...(args.length ? args : [fixedMs]));
    }
    static now() {
      return fixedMs;
    }
  }
  globalThis.Date = FixedDate;
  let res;
  try {
    res = await handleRequest(request("/api/login", {
      method: "POST",
      headers: { "cf-connecting-ip": "198.51.100.9" },
      body: { email: "admin@example.com", password: "admin-password-1" },
    }), env);
  } finally {
    globalThis.Date = RealDate;
  }
  assert.equal(res.status, 200);
  // The strictly older failure and the owner's own reservation are gone;
  // the attacker's same-millisecond reservation must survive.
  const rows = env.DB._db.prepare("SELECT id FROM login_attempts ORDER BY id").all();
  assert.deepEqual(rows.map((r) => r.id), ["same-ms-attacker"]);
});
