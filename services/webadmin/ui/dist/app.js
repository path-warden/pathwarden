// pathwarden admin console.
//
// Hand-authored vanilla-JS SPA (the form Svelte compiles to) so the embedded payload stays tiny and
// the single-binary deploy needs no runtime framework. `ui/dist` is the canonical source. Pure
// helpers live in util.js (unit-tested); this file is the DOM/fetch app. Talks only to /admin/v1/*.

import { cookie, buildHeaders, currentRoute, tsfmt } from "/web/admin/util.js";

const API = "/admin/v1";

// --- CSRF + fetch helpers --------------------------------------------------------------------

// Session guard error used to bail rendering and show the login / no-access screens.
class AuthError extends Error {
  constructor(status) {
    super("auth");
    this.status = status;
  }
}

async function api(method, path, body) {
  const headers = buildHeaders(method, body !== undefined, cookie("csrf", document.cookie));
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
    // Richer breakdowns from the metrics snapshot.
    const m = await api("GET", "/metrics");
    const byBackend = Object.entries(m.pathways_by_backend || {});
    if (byBackend.length) {
      main.append(
        el("h3", {}, "Pathways by backend"),
        el("div", { class: "row" }, ...byBackend.map(([b, n]) => badge(`${b}: ${n}`))),
      );
    }
    const byKind = Object.entries(m.relays_by_kind || {});
    if (byKind.length) {
      main.append(
        el("h3", {}, "Relays by kind"),
        el("div", { class: "row" }, ...byKind.map(([k, n]) => badge(`${k}: ${n}`))),
      );
    }
    const hstate = (v) => (v === null || v === undefined ? "unknown" : v ? "healthy" : "degraded");
    main.append(
      el("p", { class: "muted" }, `auth: ${hstate(o.auth_healthy)} · proxy: ${hstate(o.proxy_healthy)}`),
    );
    for (const d of o.health_details || []) main.append(el("p", { class: "error" }, d));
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
    const del = (path) => async () => {
      try { await api("DELETE", path); render(); } catch (e) { alert(e.message); }
    };
    main.append(el("h2", {}, "SCIM users"), el("p", { class: "muted" }, "Provisioned identities (distinct from local web users)."));
    main.append(el("div", { class: "row" }, el("button", {
      onclick: async () => {
        const username = prompt("New SCIM user name:");
        if (!username) return;
        try { await api("POST", "/users", { username, display_name: "" }); render(); } catch (e) { alert(e.message); }
      },
    }, "+ New user")));
    main.append(table(["User", ""], users.map((u) => [
      u.userName || u.name,
      el("button", { class: "danger", onclick: del(`/users/${encodeURIComponent(u.userName || u.name)}`) }, "Delete"),
    ])));
    main.append(el("h2", {}, "Groups"));
    main.append(el("div", { class: "row" }, el("button", {
      onclick: async () => {
        const name = prompt("New group name:");
        if (!name) return;
        try { await api("POST", "/groups", { name, members: [] }); render(); } catch (e) { alert(e.message); }
      },
    }, "+ New group")));
    main.append(table(["Group", "Members", "Binding", ""], groups.map((g) => [
      g.name,
      (g.members || []).join(", ") || "—",
      el("button", {
        class: "ghost",
        onclick: async () => {
          const raw = prompt(`Roles granted to members of '${g.name}' (comma-separated):`);
          if (raw === null) return;
          const roles = raw.split(",").map((r) => r.trim()).filter(Boolean);
          try { await api("PUT", `/groups/${encodeURIComponent(g.name)}/binding`, { roles }); alert("binding updated"); } catch (e) { alert(e.message); }
        },
      }, "Edit binding"),
      el("button", { class: "danger", onclick: del(`/groups/${encodeURIComponent(g.name)}`) }, "Delete"),
    ])));
  },

  async webusers(main) {
    const us = await api("GET", "/webusers");
    main.append(el("h2", {}, "Web users"), el("p", { class: "muted" }, "Local console login accounts."));
    main.append(el("div", { class: "row" }, el("button", {
      onclick: async () => {
        const username = prompt("Username:");
        if (!username) return;
        const password = prompt("Password:");
        if (!password) return;
        const roles = (prompt("Roles (comma-separated):", "admin") || "").split(",").map((r) => r.trim()).filter(Boolean);
        try { await api("POST", "/webusers", { username, roles, password }); render(); } catch (e) { alert(e.message); }
      },
    }, "+ New web user")));
    main.append(table(["Username", "Roles", ""], us.map((u) => [
      u.username,
      (u.roles || []).join(", "),
      el("span", {},
        el("button", {
          class: "ghost",
          onclick: async () => {
            const password = prompt(`New password for ${u.username}:`);
            if (!password) return;
            try { await api("PUT", `/webusers/${encodeURIComponent(u.username)}`, { password }); alert("password reset"); } catch (e) { alert(e.message); }
          },
        }, "Reset password"),
        " ",
        el("button", {
          class: "danger",
          onclick: async () => {
            if (!confirm(`Delete web user ${u.username}?`)) return;
            try { await api("DELETE", `/webusers/${encodeURIComponent(u.username)}`); render(); } catch (e) { alert(e.message); }
          },
        }, "Delete")),
    ])));
  },

  async locks(main) {
    const ls = await api("GET", "/locks");
    main.append(el("h2", {}, "Locks"));
    main.append(el("div", { class: "row" }, el("button", {
      onclick: async () => {
        const target = prompt("Lock target (username/bot):");
        if (!target) return;
        const reason = prompt("Reason:", "") || "";
        try { await api("POST", "/locks", { target, reason }); render(); } catch (e) { alert(e.message); }
      },
    }, "+ New lock")));
    main.append(table(["Target", "Reason", ""], ls.map((l) => [
      l.target,
      l.reason || "—",
      el("button", {
        class: "danger",
        onclick: async () => {
          try { await api("DELETE", `/locks/${encodeURIComponent(l.target)}`); render(); } catch (e) { alert(e.message); }
        },
      }, "Unlock"),
    ])));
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
    // Per-field mutability annotation (which present fields can change at runtime).
    const mutable = Object.entries(c.mutability || {}).filter(([, v]) => v).map(([k]) => k);
    if (mutable.length) {
      main.append(
        el("h3", {}, "Runtime-mutable fields"),
        el("div", { class: "row" }, ...mutable.map((p) => badge(p, "editable"))),
      );
    }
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
  ["webusers", "Web users"],
  ["users", "Users / groups"],
  ["config", "Configuration"],
  ["audit", "Audit log"],
  ["locks", "Locks"],
];

let session = null;
let pollTimer = null;

function current() {
  return currentRoute(location.hash, Object.keys(views));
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
