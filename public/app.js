const $ = (selector) => document.querySelector(selector);

const authView = $("#auth-view");
const listView = $("#list-view");
const message = $("#message");

function showMessage(text = "") {
  message.textContent = text;
}

async function api(path, options = {}) {
  const { headers, ...rest } = options;
  const response = await fetch(path, {
    ...rest,
    headers: { "content-type": "application/json", "x-app-request": "1", ...(headers || {}) },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "エラーが発生しました");
  return data;
}

function formJson(form) {
  return JSON.stringify(Object.fromEntries(new FormData(form).entries()));
}

async function loadScripts() {
  const params = new URLSearchParams(new FormData($("#search-form")).entries());
  for (const [key, value] of [...params.entries()]) {
    if (!value) params.delete(key);
  }
  const { scripts } = await api(`/api/scripts?${params}`);
  const list = $("#script-list");
  list.replaceChildren();
  $("#empty-message").hidden = scripts.length > 0;
  for (const script of scripts) {
    const item = document.createElement("li");
    const title = document.createElement("div");
    title.className = "script-title";
    title.textContent = script.title;
    if (script.status === "draft") {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "下書き";
      title.append(badge);
    }
    const meta = document.createElement("div");
    meta.className = "script-meta";
    const updated = new Date(script.updated_at).toLocaleDateString("ja-JP");
    meta.textContent = [
      script.genre || "ジャンル未設定",
      `出演 ${script.cast_count}人`,
      script.author_name,
      `更新 ${updated}`,
    ].join(" ・ ");
    item.append(title, meta);
    list.append(item);
  }
}

async function showApp(user) {
  authView.hidden = true;
  listView.hidden = false;
  $("#header-actions").hidden = false;
  $("#current-user").textContent = user.display_name;
  $("#invite-section").hidden = user.role !== "admin";
  await loadScripts();
}

function showAuth() {
  authView.hidden = false;
  listView.hidden = true;
  $("#header-actions").hidden = true;
}

$("#tab-login").addEventListener("click", () => {
  $("#login-form").hidden = false;
  $("#register-form").hidden = true;
  $("#tab-login").setAttribute("aria-selected", "true");
  $("#tab-register").setAttribute("aria-selected", "false");
});

$("#tab-register").addEventListener("click", () => {
  $("#login-form").hidden = true;
  $("#register-form").hidden = false;
  $("#tab-login").setAttribute("aria-selected", "false");
  $("#tab-register").setAttribute("aria-selected", "true");
});

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage();
  try {
    const { user } = await api("/api/login", { method: "POST", body: formJson(event.target) });
    await showApp(user);
  } catch (err) {
    showMessage(err.message);
  }
});

$("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage();
  try {
    const { user } = await api("/api/register", { method: "POST", body: formJson(event.target) });
    await showApp(user);
  } catch (err) {
    showMessage(err.message);
  }
});

$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: "{}" }).catch(() => {});
  showAuth();
});

$("#search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage();
  try {
    await loadScripts();
  } catch (err) {
    showMessage(err.message);
  }
});

$("#create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage();
  try {
    const body = Object.fromEntries(new FormData(event.target).entries());
    body.cast_count = Number(body.cast_count) || 0;
    await api("/api/scripts", { method: "POST", body: JSON.stringify(body) });
    event.target.reset();
    await loadScripts();
  } catch (err) {
    showMessage(err.message);
  }
});

$("#create-invite").addEventListener("click", async () => {
  showMessage();
  try {
    const { invite } = await api("/api/invites", {
      method: "POST",
      body: JSON.stringify({ expires_days: 7 }),
    });
    $("#invite-result").textContent =
      `招待コード: ${invite.code}（${new Date(invite.expires_at).toLocaleString("ja-JP")} まで有効、一回限り）`;
  } catch (err) {
    showMessage(err.message);
  }
});

$("#setup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage();
  const body = Object.fromEntries(new FormData(event.target).entries());
  const token = body.setup_token;
  delete body.setup_token;
  try {
    const { user } = await api("/api/setup", {
      method: "POST",
      headers: { "x-setup-token": token },
      body: JSON.stringify(body),
    });
    $("#setup-view").hidden = true;
    await showApp(user);
  } catch (err) {
    showMessage(err.message);
  }
});

try {
  const { user } = await api("/api/me");
  await showApp(user);
} catch {
  const { needs_setup } = await api("/api/setup-status").catch(() => ({ needs_setup: false }));
  if (needs_setup) {
    $("#setup-view").hidden = false;
  } else {
    showAuth();
  }
}
