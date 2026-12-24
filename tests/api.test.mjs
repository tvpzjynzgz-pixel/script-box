import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

import { handleRequest } from "../functions/api/[[path]].js";

// Minimal D1-compatible adapter over node:sqlite for local tests.
function fakeD1() {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
  return {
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
          statement.run(...binds);
          return { success: true };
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
