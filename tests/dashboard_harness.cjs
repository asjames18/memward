"use strict";

// Dependency-free interaction harness, driven by fixtures from real ASGI routes.
// This models DOM state and requests, not browser layout or native accessibility.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");
const fixtures = JSON.parse(fs.readFileSync(0, "utf8"));
const ui = path.join(__dirname, "..", "ui");
const html = fs.readFileSync(path.join(ui, "index.html"), "utf8");
const script = fs.readFileSync(path.join(ui, "app.js"), "utf8");

class Node {
  constructor(tag) {
    this.tagName = tag;
    this.value = "";
    this.text = "";
    this.children = [];
    this.listeners = {};
    this.dataset = {};
    this.disabled = false;
    this.hidden = false;
  }
  set textContent(text) { this.text = String(text); this.children = []; }
  get textContent() { return this.text + this.children.map((node) => node.textContent).join(""); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.text = ""; this.children = nodes; if (this.tagName === "select") this.value = ""; }
  querySelectorAll(tag) { return this.children.flatMap((child) => [ ...(child.tagName === tag ? [child] : []), ...child.querySelectorAll(tag) ]); }
  addEventListener(kind, listener) { this.listeners[kind] = listener; }
  setAttribute() {}
  removeAttribute() {}
  select() { this.selected = true; }
  focus() { document.activeElement = this; }
  emit(kind) { return this.listeners[kind]?.({ preventDefault() {} }); }
}

const ids = new Map();
for (const [, tag, name] of html.matchAll(/<(\w+)[^>]*\bid="([\w-]+)"/g)) {
  assert(!ids.has(name), `duplicate id: ${name}`);
  ids.set(name, new Node(tag));
}
const $ = (id) => { assert(ids.has(id), id); return ids.get(id); };
const copyButtons = {};
for (const [, name] of html.matchAll(/data-copy="([\w-]+)"/g)) {
  copyButtons[name] = new Node("button");
  $(name).textContent = html.match(new RegExp(`<code id="${name}">([\\s\\S]+?)</code>`))[1];
}
const document = {
  getElementById: $, createElement: (tag) => new Node(tag), body: new Node("body"),
  querySelector: (selector) => copyButtons[selector.match(/"([\w-]+)"/)[1]],
};
document.activeElement = document.body;
const window = new Node("window");
const confirmations = [];
let consent = false;
window.confirm = (message) => { confirmations.push(message); return consent; };
const calls = [];
const canary = '<img src=x onerror="probe()">PRIVATE_CANARY';
const wire = structuredClone(fixtures.pages);
// Neither arbitrary strings in safe-looking fields nor ignored raw fields should render.
Object.assign(wire.atlas.queue.items[0].payload, {
  reason: canary, categories: ["slot_downgrade", canary], source_ref: canary, text: canary,
  pinned_value: canary, slot_value: canary, pinned_value_hash: canary,
});
let override;
let postResult;
const response = (body, status = 200) => ({ status, ok: status < 300, json: async () => structuredClone(body) });
async function fetch(url, options) {
  assert.equal(options.cache, "no-store");
  assert.equal(options.redirect, "error");
  const parsed = new URL(url, "http://localhost");
  const user = parsed.searchParams.get("user_id") || decodeURIComponent(parsed.pathname.split("/").at(-1));
  calls.push({ path: parsed.pathname, user, method: options.method });
  const mocked = override?.(parsed.pathname, user, options);
  if (mocked) return mocked;
  if (parsed.pathname === "/health") return response(fixtures.health);
  if (options.method === "POST") return response(postResult);
  const key = { "/v1/events": "events", "/v1/quarantine": "queue" }[parsed.pathname] || "snapshots";
  assert(wire[user], `unexpected scope ${user}`);
  return response(wire[user][key]);
}

const navigator = {};
vm.runInNewContext(script, {
  document, window, fetch, navigator, crypto: webcrypto, AbortController, URLSearchParams,
  TextEncoder, setTimeout, clearTimeout,
});
const flush = async () => { await new Promise((resolve) => setImmediate(resolve)); };
const text = (key) => $(key).textContent;
const input = (key, value) => { $(key).value = value; $(key).emit("input"); };
const scope = (user) => input("user-id", user);
const load = async (user) => { scope(user); $("scope-form").emit("submit"); await flush(); };
const refresh = async () => { $("refresh-button").emit("click"); await flush(); };
const posts = () => calls.filter(({ method }) => method === "POST");
const review = (index) => $("quarantine").children[0].querySelectorAll("button")[index];
const counts = () => ["events", "blocked", "quarantined", "pending"].map((name) => text(`count-${name}`));

(async () => {
  await flush();
  assert.match(text("health-status"), /responded: status ok.*Last checked:/);
  assert.deepEqual(calls.map((call) => call.path), ["/health"]);
  assert.deepEqual(counts(), ["—", "—", "—", "—"]);
  override = (p) => p === "/health" && response({ status: canary });
  await $("check-health").emit("click");
  assert.match(text("health-status"), /could not be verified.*Last checked:/);
  override = null;

  // Counters describe the newest loaded window, independently of filtering.
  await load("atlas");
  assert.deepEqual(counts(), ["200", "198", "1", "1"]);
  assert.match(text("window-label"), /Scope: atlas.*Read .*UTC.*Audit dates.*200 by ID of 204.*Older/);
  assert.match(text("quarantine"), /owner_direct.*agent_inferred.*Values differ/);
  assert.match(text("quarantine"), /No fingerprint/);
  assert(!text("quarantine").includes(canary));
  assert(!text("quarantine").includes("synthetic:"));
  assert(!text("quarantine").includes("GB33BUKB"));
  assert(!text("events").includes("GB33BUKB"));
  input("event-decision", "quarantine");
  input("event-type", "overwrite");
  input("event-source", "owner_direct");
  input("event-query", "iban overwrite");
  assert.equal(text("results-count"), "1 of 200 audit records in window");
  assert.equal($("events").children.length, 1);
  input("event-query", "synthetic:supplier");
  assert.equal(text("results-count"), "0 of 200 audit records in window");
  $("filters").emit("reset");
  input("event-type", "delete");
  assert.equal($("events").children.length, 1);
  assert.match(text("events"), /Consolidation refused/);
  assert.deepEqual(counts(), ["200", "198", "1", "1"]);

  // Partial read failure retains only a stale, non-actionable same-scope snapshot.
  override = (p) => p === "/v1/quarantine" && response(fixtures.storageFailure, 503);
  await refresh();
  assert.match(text("status"), /storage is unavailable.*previous snapshot/);
  assert.equal(text("snapshot-state"), "Stale · read only");
  assert(review(0).disabled);
  await review(0).emit("click");
  assert.equal(posts().length, 0);
  override = null;
  await refresh();
  window.emit("online");
  assert(review(0).disabled);
  assert.match(text("health-status"), /Network changed/);
  await refresh();
  assert(!review(0).disabled);

  // Editing scope immediately clears filters, checkpoint, counters and review data.
  $("snapshot-id").value = "1";
  scope("birch");
  assert.equal($("snapshot-id").value, "");
  assert.equal($("event-type").value, "");
  assert.equal($("quarantine").children.length, 0);
  assert.deepEqual(counts(), ["—", "—", "—", "—"]);
  await load("birch");
  assert.deepEqual(counts(), ["1", "0", "0", "0"]);
  await load("empty");
  assert.deepEqual(counts(), ["0", "0", "0", "0"]);
  assert.match(text("events-empty"), /No audit records were returned/);

  await load("blocked");
  assert(review(0).disabled);
  assert(!review(1).disabled);
  assert.match(text("quarantine"), /Blocked writes cannot be approved/);

  // Late replies from a previous user cannot replace the selected scope.
  const releases = [];
  override = (p, user) => user === "atlas" && new Promise((resolve) => {
    const key = p === "/v1/events" ? "events" : p === "/v1/quarantine" ? "queue" : "snapshots";
    releases.push(() => resolve(response(wire.atlas[key])));
  });
  await load("atlas");
  await load("birch");
  releases.forEach((resolve) => resolve());
  await flush();
  assert.match(text("window-label"), /Scope: birch/);

  override = (p, user) => p === "/v1/events" && user === "birch" && response(wire.atlas.events);
  await refresh();
  assert.match(text("status"), /scope mismatch/);
  assert.deepEqual(counts(), ["—", "—", "—", "—"]);
  override = (p, user) => p === "/v1/quarantine" && user === "atlas" && response({
    user_id: "atlas", items: [{ id: 7, payload: { user_id: "birch" } }],
  });
  await load("atlas");
  assert.match(text("status"), /scope mismatch/);
  override = null;
  await load(fixtures.maskedUser);
  // Node WebCrypto runs off-thread; give the actual scope digest a chance to settle.
  for (let i = 0; text("snapshot-state") === "Loading" && i < 100; i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.match(text("window-label"), /Masked user ID/);
  override = (p, user) => user === "birch" && response({ user_id: wire[fixtures.maskedUser].events.user_id });
  await load("birch");
  for (let i = 0; text("snapshot-state") === "Loading" && i < 100; i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.match(text("status"), /scope mismatch/);

  // Actual action responses; malformed IDs, server errors and cancel never claim success.
  override = null;
  await load("atlas");
  await review(0).emit("click");
  assert.match(confirmations.at(-1), /APPROVE item #\d+ for user scope “atlas”/);
  assert.equal(posts().length, 0);
  consent = true;
  postResult = { ...fixtures.approval, memory_id: "123" };
  await review(0).emit("click");
  assert.match(text("action-status"), /Outcome unverified/);
  assert(review(0).disabled);
  assert.deepEqual(posts().at(-1), { path: `/v1/quarantine/${fixtures.approval.id}/approve`, user: "atlas", method: "POST" });
  await refresh();
  override = (p, user, { method }) => method === "POST" && response({ detail: canary }, 500);
  await review(0).emit("click");
  assert.match(text("action-status"), /unverified.*HTTP 500/);
  assert(!text("action-status").includes(canary));
  override = null;
  await refresh();
  postResult = fixtures.approval;
  override = (p, user, { method }) => {
    if (method === "POST") wire.atlas = fixtures.afterApprove;
  };
  await review(0).emit("click");
  assert.match(text("action-status"), /Server confirmed .* approved/);
  assert.equal(text("count-pending"), "0");
  const checkpoint = fixtures.rollback.snapshot_id;
  $("snapshot-id").value = "999999";
  const beforeUnknown = posts().length;
  await $("rollback-form").emit("submit");
  assert.equal(posts().length, beforeUnknown);
  $("snapshot-id").value = String(checkpoint);
  postResult = { ...fixtures.rollback, snapshot_id: checkpoint + 1 };
  await $("rollback-form").emit("submit");
  assert.match(text("rollback-status"), /Outcome unverified/);
  await refresh();
  $("snapshot-id").value = String(checkpoint);
  postResult = fixtures.rollback;
  override = (p, user, { method }) => {
    if (method === "POST") wire.atlas = fixtures.beforeReject;
  };
  await $("rollback-form").emit("submit");
  assert.match(confirmations.at(-1), /ROLLBACK checkpoint #\d+ for user scope “atlas”/);
  assert.match(text("rollback-status"), /Restored.*Undo checkpoint/);
  assert.deepEqual(posts().at(-1), { path: `/v1/rollback/${checkpoint}`, user: "atlas", method: "POST" });
  postResult = { ...fixtures.rejection, id: fixtures.rejection.id + 1 };
  override = null;
  await review(1).emit("click");
  assert.match(text("action-status"), /Outcome unverified/);
  await refresh();
  postResult = fixtures.rejection;
  override = (p, user, { method }) => {
    if (method === "POST") wire.atlas = fixtures.afterReject;
  };
  await review(1).emit("click");
  assert.match(confirmations.at(-1), /REJECT item #\d+ for user scope “atlas”/);
  assert.match(text("action-status"), /Server confirmed .* rejected/);
  assert.equal(text("count-pending"), "0");

  const setup = copyButtons["setup-command"];
  setup.focus();
  await setup.emit("click");
  assert.equal($("copy-selection").value, text("setup-command"));
  assert($("copy-selection").selected);
  $("close-copy").emit("click");
  assert($("copy-fallback").hidden);
  assert.equal(document.activeElement, setup);
  let clipboard;
  navigator.clipboard = { writeText: async (value) => { clipboard = value; } };
  await copyButtons["run-command"].emit("click");
  assert.equal(clipboard, text("run-command"));
  assert.match(text("copy-status"), /Command copied/);
  console.log("dashboard behavior passed");
})().catch((err) => { console.error(err); process.exitCode = 1; });
