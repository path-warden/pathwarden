// Unit tests for the console's pure helpers (run with `node --test`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { cookie, isMutating, buildHeaders, currentRoute, tsfmt } from "../dist/util.js";

test("cookie parses a value and ignores others", () => {
  assert.equal(cookie("csrf", "a=1; csrf=tok123; b=2"), "tok123");
  assert.equal(cookie("missing", "a=1"), undefined);
  assert.equal(cookie("csrf", ""), undefined);
});

test("isMutating flags state-changing methods", () => {
  for (const m of ["POST", "PUT", "DELETE", "PATCH"]) assert.equal(isMutating(m), true);
  for (const m of ["GET", "HEAD"]) assert.equal(isMutating(m), false);
});

test("buildHeaders sends CSRF only on mutations and content-type only with a body", () => {
  const get = buildHeaders("GET", false, "tok");
  assert.equal(get["x-csrf-token"], undefined);
  assert.equal(get["content-type"], undefined);

  const post = buildHeaders("POST", true, "tok");
  assert.equal(post["x-csrf-token"], "tok");
  assert.equal(post["content-type"], "application/json");

  // Mutation with an absent CSRF token still sends the (empty) header so the server can 403.
  const noTok = buildHeaders("DELETE", false, undefined);
  assert.equal(noTok["x-csrf-token"], "");
});

test("currentRoute falls back to dashboard for unknown routes", () => {
  const known = ["dashboard", "roles", "locks"];
  assert.equal(currentRoute("#/roles", known), "roles");
  assert.equal(currentRoute("#/nonsense", known), "dashboard");
  assert.equal(currentRoute("", known), "dashboard");
});

test("tsfmt formats unix seconds and handles zero", () => {
  assert.equal(tsfmt(0), "—");
  assert.equal(tsfmt(1700000000), "2023-11-14 22:13:20");
});
