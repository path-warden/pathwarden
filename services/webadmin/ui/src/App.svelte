<script>
  import { onMount } from "svelte";
  import { api, AuthError } from "./api.js";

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
  let route = "dashboard";
  let data = null;
  let error = null;
  let authStatus = null;
  let timer = null;

  const ENDPOINT = {
    dashboard: "/overview",
    relays: "/relays",
    hosts: "/hosts",
    pathways: "/pathways",
    connectors: "/connectors",
    roles: "/roles",
    config: "/config",
    audit: "/audit?limit=200",
  };

  async function load() {
    if (timer) clearTimeout(timer);
    error = null;
    try {
      if (route === "users") {
        const [users, groups] = await Promise.all([api("GET", "/users"), api("GET", "/groups")]);
        data = { users, groups };
      } else {
        data = await api("GET", ENDPOINT[route] || "/overview");
      }
      if (route === "dashboard") timer = setTimeout(load, 5000);
    } catch (e) {
      if (e instanceof AuthError) authStatus = e.status;
      else error = e.message;
    }
  }

  async function terminate(id) {
    try { await api("DELETE", `/pathways/${encodeURIComponent(id)}`); load(); }
    catch (e) { alert(e.message); }
  }

  async function applyConfig(path, raw) {
    let value;
    try { value = JSON.parse(raw); } catch { return alert("value must be valid JSON"); }
    try { const r = await api("PUT", "/config", { path, value }); alert(`${path}: ${r.outcome}`); load(); }
    catch (e) { alert(e.message); }
  }

  function go(r) { route = r; load(); }

  onMount(async () => {
    try { session = await api("GET", "/session"); load(); }
    catch (e) { authStatus = e instanceof AuthError ? e.status : 401; }
  });
</script>

{#if authStatus === 401}
  <div class="center"><div>
    <h2>Sign in required</h2>
    <a href="/web/login"><button>Go to login</button></a>
  </div></div>
{:else if authStatus === 403}
  <div class="center"><div>
    <h2>Insufficient privileges</h2>
    <p class="muted">The admin console requires the 'admin' role.</p>
  </div></div>
{:else}
  <header>
    <h1>pathwarden</h1><span class="muted">admin console</span>
    <div class="spacer"></div>
    <span class="user">{session?.username ?? ""}</span>
  </header>
  <div class="layout">
    <nav>
      {#each NAV as [id, label]}
        <a class:active={route === id} on:click={() => go(id)}>{label}</a>
      {/each}
    </nav>
    <main>
      {#if error}<p class="error">Error: {error}</p>{/if}
      <!-- Per-view rendering omitted here for brevity; the committed dist/app.js is the full,
           framework-free build that renders every view, edits roles/config, and terminates
           pathways. This source mirrors its structure. -->
      {#if data}<pre>{JSON.stringify(data, null, 2)}</pre>{/if}
    </main>
  </div>
{/if}
