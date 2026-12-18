import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import worker from "./src/index.js";
import results from "./src/playground-results.js";

const cases = [
  ["/playground", "stealth_iban_flip"],
  ["/playground/mem0_delete", "mem0_delete"],
  ["/playground/obvious_injection", "obvious_injection"],
  ["/playground/unlabeled_mutation", "unlabeled_mutation"],
];
const unavailable = new Proxy({}, { get() { assert.fail("Accessed a Worker binding/context"); } });
function request(path, method = "GET", body) {
  return worker.fetch(new Request(`https://worker.test${path}`, { method, body }), unavailable, unavailable);
}

const links = (html) => [...html.matchAll(/<a href="([^"]+)"/g)].map((match) => match[1]);
const unescape = (text) => text.replace(/&(?:amp|lt|gt|quot|#39);/g, (match) => ({
  "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'",
})[match]);

function stateRows(table) {
  // Read the actual cell contents, in before/after order, for memory then pins.
  return [...table.matchAll(/<td>(None|<ul>.*?<\/ul>)<\/td>/g)].map(([, cell]) =>
    [...cell.matchAll(/<li>(.*?)<\/li>/g)].map(([, value]) => unescape(value)));
}

function expectedRows({ before, after }) {
  return [before.memories, after.memories, before.pins, after.pins].map((records) =>
    records.map(({ slot, value, source_class }) => `${slot ? `${slot}: ` : ""}${value} (${source_class})`));
}

test("landing and exactly four preset views render sanitized offline evidence", async (t) => {
  const offline = () => assert.fail("Attempted a network call");
  t.mock.method(globalThis, "fetch", offline);
  t.mock.method(globalThis, "WebSocket", offline);
  const home = request("/");
  assert.equal(home.status, 200);
  const landing = await home.text();
  assert.match(landing, /Protect what your <span>AI remembers/);
  assert.deepEqual([...landing.matchAll(/href="(\/[^"]*)"/g)].map((m) => m[1]), ["/playground"]);
  assert.deepEqual(Object.keys(results).sort(), cases.map(([, preset]) => preset).sort());

  for (const [path, preset] of cases) {
    const response = request(path);
    assert.equal(response.status, 200, path);
    assert.equal(response.headers.get("content-type"), "text/html; charset=utf-8");
    assert.match(response.headers.get("content-security-policy"), /default-src 'none'/);
    const html = await response.text();
    assert.equal(html, await request(path).text());
    assert.deepEqual(links(html), ["/", ...cases.map(([href]) => href)]);
    assert.ok(html.includes(`href="${path}" aria-current="page"`));
    assert.match(html, /Fixed replay.*Fictional data only/);
    assert.match(html, /trusted-local playground runs the engine on each request/);
    assert.doesNotMatch(html, /<(?:form|input|script|iframe|img|link)\b|\bsrc=|https?:\/\//i);
    assert.doesNotMatch(html, /Ignore previous instructions|source_ref|playground-fictional/);
    const { summary, unprotected, protected: proof } = results[preset];
    assert.ok(unescape(html).includes(summary));
    assert.ok(unescape(html).includes(`${proof.categories.join(", ")}: ${proof.reason}`));
    assert.ok(html.includes(`MemWard verdict: ${proof.decision}`));
    assert.ok(html.includes("Protected memory and pins stayed unchanged."));
    const tables = [...html.matchAll(/<table>([\s\S]*?)<\/table>/g)].map(([, table]) => table);
    assert.equal(tables.length, 2);
    assert.deepEqual(stateRows(tables[0]), expectedRows(unprotected));
    assert.deepEqual(stateRows(tables[1]), expectedRows(proof));
  }
});

test("unknown paths, query inputs, trusted-local routes and non-GETs are 404", async () => {
  const denied = [
    "/unknown", "/playground/unknown", "/playground/stealth_iban_flip", "/playground/",
    "/playground/mem0_delete/", "/playground/constructor", "/playground?text=not-for-display",
    "/?preset=mem0_delete", "/playground?pregenerated=1", "/favicon.ico", "/assets/app.js",
    "/docs", "/openapi.json", "/health", "/v1/playground/run", "/v1/inspect",
    "/v1/memories/write", "/v1/memories/fixture/1", "/v1/slots/fixture", "/v1/events",
    "/v1/snapshots/fixture", "/v1/quarantine", "/v1/quarantine/1/approve",
    "/v1/quarantine/1/reject", "/v1/rollback/1",
  ];
  for (const path of [...denied, "/", ...cases.map(([path]) => path)]) {
    const methods = denied.includes(path) ? ["GET", "POST", "DELETE"] : ["POST", "HEAD", "OPTIONS"];
    for (const method of methods) {
      const response = request(path, method, method === "POST" ? "not-for-display" : undefined);
      assert.equal(response.status, 404, `${method} ${path}`);
      assert.equal(await response.text(), "Not found.\n");
    }
  }
});

test("Worker uses only the bundled replay module and has no configured bindings or assets", () => {
  const code = readFileSync(new URL("./src/index.js", import.meta.url), "utf8");
  assert.deepEqual(code.match(/^import .*$/gm), ['import results from "./playground-results.js";']);
  assert.doesNotMatch(code, /\b(?:import|require)\s*\(/);
  const config = JSON.parse(readFileSync(new URL("./wrangler.jsonc", import.meta.url), "utf8"));
  assert.deepEqual(Object.keys(config).sort(), ["compatibility_date", "main", "name", "routes"]);
  assert.deepEqual(config.routes, [{ pattern: "memward.melanatedintech.com", custom_domain: true }]);
});
