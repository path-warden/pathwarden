// pathwarden admin console.
//
// Authored as a small vanilla-JS SPA (the form Svelte compiles to) so the embedded payload stays
// tiny and the single-binary deploy needs no runtime framework. Talks exclusively to /admin/v1/*.
// The `ui/src` Svelte sources compile to this `ui/dist` bundle; this hand-written bundle is the
// committed artifact embedded by rust-embed so `cargo build` never needs Node.

const API = "/admin/v1";

// --- CSRF + fetch helpers --------------------------------------------------------------------

function cookie(name) {
  return document.cookie
    .split(";")
    .map((c) => c.trim().split("="))
    .find(([k]) => k === name)?.[1];
}

// Session guard error used to bail rendering and show the login / no-access screens.
class AuthError extends Error {
  constructor(status) {
    super("auth");
    this.status = status;
  }
}

async function api(method, path, body) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = cookie("csrf") || "";
  const resp = await fetch(API + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  if (resp.status === 401) throw new AuthError(401);
  if (resp.status === 403) throw new AuthError(403);
  const text = await resp.text();
  const data = text ? JSON.parse(text) : null;
  if (!resp.ok) throw new Error((data && data.error) || resp.statusText);
  return data;
}

// --- tiny DOM helpers ------------------------------------------------------------------------

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k === "html") e.innerHTML = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null) e.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null) continue;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}

function table(cols, rows) {
  if (!rows.length) return el("p", { class: "muted" }, "Nothing to show.");
  return el(
    "table",
    {},
    el("thead", {}, el("tr", {}, ...cols.map((c) => el("th", {}, c)))),
    el("tbody", {}, ...rows.map((r) => el("tr", {}, ...r.map((cell) => el("td", {}, cell))))),
  );
}

function badge(text, cls) {
  return el("span", { class: "badge " + (cls || text || "").toLowerCase() }, text);
}

function tsfmt(unix) {
  if (!unix) return "—";
  return new Date(unix * 1000).toISOString().replace("T", " ").slice(0, 19);
}

// --- views -----------------------------------------------------------------------------------

const views = {
  async dashboard(main) {
    const o = await api("GET", "/overview");
    const tiles = el("div", { class: "tiles" });
    const tile = (n, l) => el("div", { class: "tile" }, el("div", { class: "n" }, n), el("div", { class: "l" }, l));
    tiles.append(tile(o.relays, "relays"), tile(o.hosts, "host agents"), tile(o.connectors, "sso connectors"));
    const byStatus = Object.entries(o.pathways || {});
    tiles.append(tile(byStatus.reduce((a, [, n]) => a + n, 0), "pathways"));
    main.append(el("h2", {}, "Cluster overview"), tiles);
    if (byStatus.length) {
      main.append(
        el("h3", {}, "Pathways by status"),
        el("div", { class: "row" }, ...byStatus.map(([s, n]) => badge(`${s}: ${n}`, s))),
      );
    }
    main.append(
      el("p", { class: "muted" }, `auth: ${o.auth_healthy ? "healthy" : "degraded"} · proxy: ${o.proxy_healthy ? "healthy" : "degraded"}`),
    );
  },

  async relays(main) {
    const rs = await api("GET", "/relays");
    main.append(
      el("h2", {}, "Connected relays"),
      table(["ID", "Kind", "Connected"], rs.map((r) => [r.id, badge(r.kind), tsfmt(r.connected_at_unix)])),
    );
  },

  async hosts(main) {
    const hs = await api("GET", "/hosts");
    main.append(
      el("h2", {}, "Host agents"),
      table(
        ["Host", "Capacity", "Labels"],
        hs.map((h) => [
          h.host_id,
          h.unbounded ? `${h.in_use} / ∞` : `${h.in_use} / ${h.capacity}`,
          Object.entries(h.labels || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "—",
        ]),
      ),
    );
  },

  async pathways(main) {
    const ps = await api("GET", "/pathways");
    main.append(
      el("h2", {}, "Pathways"),
      table(
        ["ID", "Owner", "Backend", "Status", "Expires", ""],
        ps.map((p) => [
          p.id,
          p.owner,
          p.backend + (p.host_id ? ` @ ${p.host_id}` : ""),
          badge(p.status),
          tsfmt(p.expires_at_unix),
          el("button", {
            class: "danger",
            onclick: async (e) => {
              e.target.disabled = true;
              try {
                await api("DELETE", `/pathways/${encodeURIComponent(p.id)}`);
                render();
              } catch (err) {
                alert(err.message);
                e.target.disabled = false;
              }
            },
          }, "Terminate"),
        ]),
      ),
    );
  },

  async connectors(main) {
    const cs = await api("GET", "/connectors");
    main.append(
      el("h2", {}, "SSO connectors"),
      table(["Name", "Issuer", "Scopes", "Login"], cs.map((c) => [c.name, c.issuer, c.scopes, c.login_path])),
    );
  },

  async roles(main) {
    const rs = await api("GET", "/roles");
    main.append(el("h2", {}, "Roles"));
    main.append(
      el("div", { class: "row" },
        el("button", { onclick: () => roleEditor(main, null) }, "+ New role")),
    );
    main.append(
      table(
        ["Name", "Origin", "Allow", "Deny", ""],
        rs.map((r) => [
          r.name,
          badge(r.origin),
          String((r.allow || []).length),
          String((r.deny || []).length),
          r.editable
            ? el("span", {},
                el("button", { class: "ghost", onclick: () => roleEditor(main, r) }, "Edit"),
                " ",
                el("button", {
                  class: "danger",
                  onclick: async () => {
                    if (!confirm(`Delete role ${r.name}?`)) return;
                    try { await api("DELETE", `/roles/${encodeURIComponent(r.name)}`); render(); }
                    catch (e) { alert(e.message); }
                  },
                }, "Delete"))
            : el("span", { class: "muted" }, "read-only"),
        ]),
      ),
    );
  },

  async users(main) {
    const [users, groups] = await Promise.all([api("GET", "/users"), api("GET", "/groups")]);
    main.append(
      el("h2", {}, "Users"),
      table(["User"], users.map((u) => [JSON.stringify(u.userName || u.name || u)])),
      el("h2", {}, "Groups"),
      table(["Group"], groups.map((g) => [JSON.stringify(g.displayName || g.name || g)])),
    );
  },

  async config(main) {
    const c = await api("GET", "/config");
    main.append(el("h2", {}, "Configuration"));
    if (c.pending_restart && c.pending_restart.length) {
      main.append(el("p", { class: "pending" }, "Pending restart: " + c.pending_restart.join(", ")));
    }
    main.append(el("h3", {}, "Runtime-editable"));
    const mut = el("div", {});
    for (const path of c.runtime_mutable_paths) {
      const input = el("input", { value: "", placeholder: "new JSON value, e.g. 50" });
      mut.append(
        el("div", { class: "row" },
          el("code", {}, path),
          input,
          el("button", {
            onclick: async () => {
              let value;
              try { value = JSON.parse(input.value); }
              catch { return alert("value must be valid JSON"); }
              try {
                const r = await api("PUT", "/config", { path, value });
                alert(`${path}: ${r.outcome}`);
                render();
              } catch (e) { alert(e.message); }
            },
          }, "Apply")),
      );
    }
    main.append(mut);
    main.append(el("h3", {}, "Effective (secrets redacted)"));
    main.append(el("pre", {}, JSON.stringify(c.effective, null, 2)));
  },

  async audit(main) {
    const events = await api("GET", "/audit?limit=200");
    main.append(
      el("h2", {}, "Audit log"),
      table(
        ["Kind", "Fields"],
        events.map((e) => [
          badge(e.kind, e.kind === "audit.buffer_overflow" ? "failed" : ""),
          Object.entries(e.fields || {}).map(([k, v]) => `${k}=${v}`).join(" "),
        ]),
      ),
    );
  },
};

function roleEditor(main, existing) {
  const isNew = !existing;
  const model = existing || { name: "", allow: [], deny: [] };
  const nameInput = el("input", { value: model.name, placeholder: "role-name", disabled: isNew ? null : "" });
  const rulesArea = el("textarea", {}, JSON.stringify({ allow: model.allow, deny: model.deny }, null, 2));
  const msg = el("span", { class: "error" });
  main.innerHTML = "";
  main.append(
    el("h2", {}, isNew ? "New role" : `Edit role: ${model.name}`),
    el("div", { class: "row" }, "Name:", nameInput),
    el("p", { class: "muted" }, "Rules (allow/deny arrays of { resources, actions, labels }):"),
    rulesArea,
    el("div", { class: "row" },
      el("button", {
        onclick: async () => {
          let rules;
          try { rules = JSON.parse(rulesArea.value); }
          catch { msg.textContent = "rules must be valid JSON"; return; }
          const role = { name: isNew ? nameInput.value : model.name, allow: rules.allow || [], deny: rules.deny || [] };
          try {
            if (isNew) await api("POST", "/roles", role);
            else await api("PUT", `/roles/${encodeURIComponent(role.name)}`, role);
            render();
          } catch (e) { msg.textContent = e.message; }
        },
      }, "Save"),
      el("button", { class: "ghost", onclick: () => render() }, "Cancel"),
      msg),
  );
}

// --- shell + routing -------------------------------------------------------------------------

const NAV = [
  ["dashboard", "Dashboard"],
  ["relays", "Relays"],
  ["hosts", "Host agents"],
  ["pathways", "Pathways"],
  ["connectors", "Connectors"],
  ["roles", "Roles"],
  ["users", "Users"],
  ["config", "Configuration"],
  ["audit", "Audit log"],
];

let session = null;
let pollTimer = null;

function current() {
  const h = location.hash.replace(/^#\/?/, "");
  return views[h] ? h : "dashboard";
}

async function render() {
  if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  const app = document.getElementById("app");
  const route = current();
  const main = el("main", {});
  app.innerHTML = "";
  app.append(
    el("header", {},
      el("h1", {}, "pathwarden"),
      el("span", { class: "muted" }, "admin console"),
      el("div", { class: "spacer" }),
      el("span", { class: "user" }, session ? session.username : ""),
      el("button", {
        class: "ghost",
        onclick: async () => { try { await api("POST", "/logout"); } finally { location.href = "/web/login"; } },
      }, "Log out")),
    el("div", { class: "layout" },
      el("nav", {}, ...NAV.map(([id, label]) =>
        el("a", { class: id === route ? "active" : "", href: "#/" + id }, label))),
      main),
  );
  try {
    await views[route](main);
    // The dashboard polls for live updates.
    if (route === "dashboard") pollTimer = setTimeout(render, 5000);
  } catch (e) {
    if (e instanceof AuthError) return guard(e.status);
    main.append(el("p", { class: "error" }, "Error: " + e.message));
  }
}

function guard(status) {
  const app = document.getElementById("app");
  app.innerHTML = "";
  if (status === 401) {
    app.append(el("div", { class: "center" },
      el("div", {},
        el("h2", {}, "Sign in required"),
        el("p", { class: "muted" }, "Your session has expired."),
        el("a", { href: "/web/login" }, el("button", {}, "Go to login")))));
  } else {
    app.append(el("div", { class: "center" },
      el("div", {},
        el("h2", {}, "Insufficient privileges"),
        el("p", { class: "muted" }, "The admin console requires the 'admin' role."))));
  }
}

async function boot() {
  try {
    session = await api("GET", "/session");
  } catch (e) {
    return guard(e instanceof AuthError ? e.status : 401);
  }
  window.addEventListener("hashchange", render);
  render();
}

boot();
