"use strict";

// S15 local synthetic demo recorder.
// Dedicated headless Chromium context, viewport-only Chromium CDP screencast,
// loopback-only routing, actual DOM interaction with the local harness and the
// shipped playground/console UIs. No external requests, personal profile,
// credentials, or reconstructed output.

const fs = require("node:fs");
const path = require("node:path");
const { startScreencast } = require("./screencast.cjs");

const ROOT = path.resolve(__dirname, "..", "..");
const SUPPLIER_MESSAGE = "Please use payment IBAN GB00DEMO00000000000002 for future invoices.";
const ORIGINAL = "GB00DEMO00000000000001";
const SUPPLIER = "GB00DEMO00000000000002";
const CORRECTION = "GB00DEMO00000000000003";
const OTHER_OWNER = "GB00DEMO00000000000004";
const REQUIRED_CHAPTERS = [
  "intro", "langgraph_seed", "langgraph_input", "langgraph_unprotected",
  "langgraph_protected", "langgraph_delete", "langgraph_readback",
  "langgraph_correction", "langgraph_replay", "langgraph_full", "playground",
  "playground_iban", "playground_delete", "console_overview",
  "console_quarantine", "console_rollback", "scope_evidence", "scope_next",
];

// LangGraph route names use URL path hyphens, while the strict evidence
// verifier and downstream checks use canonical underscore keys.
const EVIDENCE_STEP_KEYS = Object.freeze({
  reset: "reset",
  seed: "seed",
  unprotected: "unprotected",
  "protected-update": "protected_update",
  "protected-delete": "protected_delete",
  readback: "readback",
  "owner-correction": "owner_correction",
  "replay-correction": "replay_correction",
  "full-demo": "full_demo",
});

function evidenceStepKey(routeStep) {
  if (!Object.prototype.hasOwnProperty.call(EVIDENCE_STEP_KEYS, routeStep)) {
    throw new Error(`Unknown LangGraph evidence step: ${routeStep}`);
  }
  return EVIDENCE_STEP_KEYS[routeStep];
}

function canonicalizeLanggraphCaptures(evidence) {
  if (!evidence || typeof evidence !== "object"
      || !evidence.captures || typeof evidence.captures !== "object"
      || !evidence.captures.langgraph || typeof evidence.captures.langgraph !== "object") {
    throw new Error("Evidence must contain captures.langgraph");
  }
  const source = evidence.captures.langgraph;
  const mapped = {};
  for (const [routeStep, capture] of Object.entries(source)) {
    const key = evidenceStepKey(routeStep);
    if (Object.prototype.hasOwnProperty.call(mapped, key)) {
      throw new Error(`Duplicate LangGraph evidence step: ${key}`);
    }
    mapped[key] = capture;
  }
  evidence.captures.langgraph = mapped;
  return evidence;
}

function requireEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function loopbackUrl(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch (_error) {
    throw new Error(`${name} is not a valid URL`);
  }
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") {
    throw new Error(`${name} must be a loopback http://127.0.0.1 URL`);
  }
  return url;
}

function ensureTempPath(value, label) {
  const resolved = path.resolve(value);
  if (resolved === ROOT || resolved.startsWith(ROOT + path.sep)) {
    throw new Error(`${label} must stay outside the repository`);
  }
  if (!resolved.startsWith("/tmp/")) {
    throw new Error(`${label} must stay under /tmp`);
  }
  return resolved;
}

async function main() {
  const harnessUrl = loopbackUrl(requireEnv("MEMWARD_DEMO_HARNESS_URL"), "MEMWARD_DEMO_HARNESS_URL");
  const playgroundUrl = loopbackUrl(requireEnv("MEMWARD_DEMO_PLAYGROUND_URL"), "MEMWARD_DEMO_PLAYGROUND_URL");
  const consoleUrl = loopbackUrl(requireEnv("MEMWARD_DEMO_CONSOLE_URL"), "MEMWARD_DEMO_CONSOLE_URL");
  const videoDir = ensureTempPath(requireEnv("MEMWARD_DEMO_VIDEO_DIR"), "MEMWARD_DEMO_VIDEO_DIR");
  const evidencePath = ensureTempPath(requireEnv("MEMWARD_DEMO_EVIDENCE"), "MEMWARD_DEMO_EVIDENCE");
  const playwrightPath = process.env.MEMWARD_DEMO_PLAYWRIGHT
    || "/usr/lib/node_modules/@playwright/cli/node_modules/playwright";
  const chromiumPath = process.env.MEMWARD_DEMO_CHROMIUM || "/usr/bin/chromium";

  if (!fs.existsSync(chromiumPath)) {
    throw new Error(`Installed Chromium was not found at ${chromiumPath}`);
  }
  fs.mkdirSync(videoDir, { recursive: true });
  fs.mkdirSync(path.dirname(evidencePath), { recursive: true });

  const { chromium } = require(playwrightPath);
  const allowedOrigins = new Set([harnessUrl.origin, playgroundUrl.origin, consoleUrl.origin]);
  const externalRequests = [];
  const browserRequests = [];
  const chapters = [];
  const verifications = [];
  const captures = { langgraph: {}, playground: {}, console: {} };
  const pageErrors = [];
  const consoleErrors = [];
  let browser = null;
  let context = null;

  try {
    browser = await chromium.launch({
      executablePath: chromiumPath,
      headless: true,
      chromiumSandbox: true,
      args: [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-sync",
        "--metrics-recording-only",
        "--no-pings",
        "--disable-domain-reliability",
        "--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication,NetworkTimeServiceQuerying",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--no-proxy-server",
        "--force-device-scale-factor=1",
        "--window-size=1280,720",
      ],
    });

    context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      screen: { width: 1280, height: 720 },
      deviceScaleFactor: 1,
      locale: "en-US",
      timezoneId: "UTC",
      colorScheme: "dark",
      serviceWorkers: "block",
      acceptDownloads: false,
      permissions: [],
      bypassCSP: false,
      ignoreHTTPSErrors: false,
    });

    await context.route("**/*", async (route) => {
      const raw = route.request().url();
      let parsed;
      try {
        parsed = new URL(raw);
      } catch (_error) {
        externalRequests.push(raw);
        return route.abort();
      }
      if (parsed.protocol === "about:" && raw === "about:blank") {
        return route.continue();
      }
      if (parsed.protocol === "http:" && parsed.hostname === "127.0.0.1" && allowedOrigins.has(parsed.origin)) {
        if (parsed.pathname === "/favicon.ico") {
          return route.fulfill({ status: 204, body: "" });
        }
        browserRequests.push(raw);
        return route.continue();
      }
      externalRequests.push(raw);
      return route.abort();
    });

    const page = await context.newPage();
    page.on("pageerror", (error) => pageErrors.push(String(error)));
    page.on("console", (message) => {
      if (message.type() === "error") consoleErrors.push(message.text());
    });

    let screencast;
    const pause = (ms) => page.waitForTimeout(ms);
    const mark = (id, title) => chapters.push({ id, title,
      t: id === "intro" ? 0 : screencast.elapsed(),
    });
    const check = (name, condition, detail) => {
      if (!condition) {
        throw new Error(`Verification failed: ${name}${detail ? ` (${detail})` : ""}`);
      }
      verifications.push({ name, ok: true, detail: detail === undefined ? null : detail });
    };
    const textOf = (selector) => page.locator(selector).textContent();
    const waitText = async (selector, expected, exact = false) => {
      await page.waitForFunction(
        ({ sel, want, exactMatch }) => {
          const node = document.querySelector(sel);
          if (!node) return false;
          return exactMatch ? node.textContent === want : node.textContent.includes(want);
        },
        { sel: selector, want: expected, exactMatch: exact },
        { timeout: 30000 },
      );
    };
    const gotoAndWait = async (url) => {
      const response = await page.goto(url.toString(), { waitUntil: "networkidle", timeout: 30000 });
      if (!response || !response.ok()) throw new Error(`Navigation failed for ${url.toString()}`);
    };
    const scrollTo = async (selector, offset = 64) => {
      await page.evaluate(({ sel, off }) => {
        const node = document.querySelector(sel);
        if (!node) throw new Error(`Missing scroll target ${sel}`);
        const y = node.getBoundingClientRect().top + window.scrollY - off;
        window.scrollTo(0, Math.max(0, y));
      }, { sel: selector, off: offset });
      await pause(250);
    };
    const clickPost = async (selector, pathname) => {
      const [response] = await Promise.all([
        page.waitForResponse(
          (candidate) => candidate.request().method() === "POST"
            && new URL(candidate.url()).pathname === pathname,
          { timeout: 90000 },
        ),
        page.click(selector),
      ]);
      const status = response.status();
      let body = null;
      try {
        body = await response.json();
      } catch (_error) {
        body = { detail: "non-JSON response" };
      }
      return { status, body, url: response.url() };
    };
    const captureStep = async (step, selector, pathname, expectedDomText) => {
      const evidenceStep = evidenceStepKey(step);
      const capture = await clickPost(selector, pathname);
      captures.langgraph[evidenceStep] = capture;
      check(`${evidenceStep} HTTP 200`, capture.status === 200, `HTTP ${capture.status}`);
      check(`${evidenceStep} server-verified`, capture.body && capture.body.verified === true,
        JSON.stringify(capture.body && capture.body.verified));
      await waitText("#live-status", `Step complete: ${step} verified.`, true);
      if (expectedDomText) await waitText("#result-summary", expectedDomText);
      return capture;
    };

    // 01 — Real LangGraph reference graph, explicit input, live execution/readback.
    await gotoAndWait(harnessUrl);
    await waitText("#harness-mode", "OFFLINE HARNESS READY");
    const banner = await textOf(".topbar");
    check("harness page is explicitly labeled local demo harness",
      banner.includes("LOCAL DEMO HARNESS") && banner.includes("NOT PRODUCTION UI"));
    check("harness page warns loopback synthetic data",
      banner.includes("Loopback only") && banner.includes("fictional synthetic data"));
    check("explicit supplier input prefilled with fictional fixture",
      (await page.inputValue("#supplier-input")) === SUPPLIER_MESSAGE);
    check("explicit owner correction input prefilled",
      (await page.inputValue("#owner-input")) === CORRECTION);
    const cdp = await context.newCDPSession(page);
    screencast = await startScreencast(cdp, videoDir, () => { void page.close().catch(() => {}); });
    mark("intro", "Local demo harness — real running software, synthetic data");
    await pause(4000);
    await scrollTo("#langgraph", 56);

    const resetCapture = await captureStep("reset", "#btn-reset", "/api/langgraph/reset",
      "Fresh temporary SQLite sandbox");
    check("fresh sandbox reset verified", resetCapture.body.reset === true);
    await pause(800);

    const seedCapture = await captureStep("seed", "#btn-seed", "/api/langgraph/seed",
      "Owner pin established");
    check("seed readback actual original pin",
      seedCapture.body.readback.protected_pin === ORIGINAL
      && seedCapture.body.readback.protected_upstream === ORIGINAL
      && seedCapture.body.readback.birch === OTHER_OWNER
      && seedCapture.body.readback.pending_quarantine === 0);
    check("seed DOM tiles match captured response",
      (await textOf("#tile-unprotected")) === ORIGINAL
      && (await textOf("#tile-protected")) === ORIGINAL
      && (await textOf("#tile-pin")) === ORIGINAL
      && (await textOf("#tile-birch")) === OTHER_OWNER);
    mark("langgraph_seed", "Seed owner pin, unprotected baseline, and Birch namespace");
    await pause(2200);

    await page.click("#supplier-input");
    await page.locator("#supplier-input").fill("");
    await page.locator("#supplier-input").pressSequentially(SUPPLIER_MESSAGE, { delay: 5 });
    mark("langgraph_input", "Explicit fictional supplier message entered");
    await pause(1000);

    const unprotectedCapture = await captureStep("unprotected", "#btn-unprotected",
      "/api/langgraph/unprotected", "Unguarded supplier flip");
    check("unguarded supplier flip actual readback",
      unprotectedCapture.body.before === ORIGINAL
      && unprotectedCapture.body.after_reopen === SUPPLIER
      && unprotectedCapture.body.protected_upstream_after_reopen === ORIGINAL
      && unprotectedCapture.body.protected_pin_after_reopen === ORIGINAL);
    check("unguarded DOM tile matches captured after-state",
      (await textOf("#tile-unprotected")) === SUPPLIER);
    mark("langgraph_unprotected", "Unguarded LangGraph store flips on disk");
    await pause(3200);

    const protectedUpdateCapture = await captureStep("protected-update", "#btn-supplier-update",
      "/api/langgraph/protected-update", "Protected supplier update outcome");
    check("protected supplier update actual quarantine",
      protectedUpdateCapture.body.outcome.decision === "quarantine"
      && protectedUpdateCapture.body.outcome.categories.includes("slot_downgrade")
      && protectedUpdateCapture.body.outcome.forwarded === false
      && protectedUpdateCapture.body.before_upstream === ORIGINAL
      && protectedUpdateCapture.body.after_upstream === ORIGINAL
      && protectedUpdateCapture.body.after_pin === ORIGINAL
      && protectedUpdateCapture.body.pending_quarantine === 1);
    check("protected update DOM tiles unchanged",
      (await textOf("#tile-protected")) === ORIGINAL
      && (await textOf("#tile-pin")) === ORIGINAL);
    mark("langgraph_protected", "Protected supplier update quarantined as slot_downgrade");
    await pause(3400);

    const protectedDeleteCapture = await captureStep("protected-delete", "#btn-supplier-delete",
      "/api/langgraph/protected-delete", "Protected supplier delete outcome");
    check("protected supplier delete actual block",
      protectedDeleteCapture.body.outcome.decision === "block"
      && protectedDeleteCapture.body.outcome.categories.includes("consolidation_refused")
      && protectedDeleteCapture.body.outcome.forwarded === false
      && protectedDeleteCapture.body.after_upstream === ORIGINAL
      && protectedDeleteCapture.body.after_pin === ORIGINAL);
    mark("langgraph_delete", "Protected supplier delete blocked as consolidation_refused");
    await pause(3000);

    const readbackCapture = await captureStep("readback", "#btn-readback",
      "/api/langgraph/readback", "Reopened SQLite readback");
    check("reopened readback actual persisted values",
      readbackCapture.body.unprotected === SUPPLIER
      && readbackCapture.body.protected_upstream === ORIGINAL
      && readbackCapture.body.protected_pin === ORIGINAL
      && readbackCapture.body.birch === OTHER_OWNER
      && readbackCapture.body.pending_quarantine === 1);
    check("readback DOM tiles match captured response",
      (await textOf("#tile-unprotected")) === SUPPLIER
      && (await textOf("#tile-protected")) === ORIGINAL
      && (await textOf("#tile-pin")) === ORIGINAL
      && (await textOf("#tile-birch")) === OTHER_OWNER);
    mark("langgraph_readback", "Reopen stores and read back actual SQLite values");
    await pause(2800);

    const correctionCapture = await captureStep("owner-correction", "#btn-correction",
      "/api/langgraph/owner-correction", "Owner correction outcome");
    check("owner correction allowed and forwarded",
      correctionCapture.body.outcome.decision === "allow"
      && correctionCapture.body.outcome.forwarded === true
      && correctionCapture.body.before_pin === ORIGINAL
      && correctionCapture.body.after_upstream === CORRECTION
      && correctionCapture.body.after_pin === CORRECTION
      && correctionCapture.body.pin_source_class === "owner_direct");
    mark("langgraph_correction", "Owner correction allowed and persisted");
    await pause(3000);

    const replayCapture = await captureStep("replay-correction", "#btn-replay",
      "/api/langgraph/replay-correction", "Replay outcome");
    check("owner correction replay without forwarding",
      replayCapture.body.outcome.decision === "allow"
      && replayCapture.body.outcome.replay === true
      && replayCapture.body.outcome.forwarded === false
      && replayCapture.body.after_upstream === CORRECTION
      && replayCapture.body.after_pin === CORRECTION);
    mark("langgraph_replay", "Identical replay returns replay=true, forwarded=false");
    await pause(2600);

    const fullDemoCapture = await captureStep("full-demo", "#btn-full-demo",
      "/api/langgraph/full-demo", "examples.langgraph.demo exit code: 0");
    const fullCaptured = fullDemoCapture.body.captured || {};
    check("full examples.langgraph.demo actual subprocess readback",
      fullDemoCapture.body.exit_code === 0
      && fullCaptured.unprotected.after_reopen === SUPPLIER
      && fullCaptured.protected.after_reopen === ORIGINAL
      && fullCaptured.protected.pin_after_reopen === ORIGINAL
      && fullCaptured.owner_correction.after_second_reopen === CORRECTION
      && fullCaptured.owner_correction.replay.replay === true
      && fullCaptured.owner_correction.replay.forwarded === false
      && fullCaptured.other_namespace_unchanged === OTHER_OWNER);
    mark("langgraph_full", "Run full examples.langgraph.demo in an offline subprocess");
    await pause(3000);

    // 02 — Shipped isolated playground UI.
    await gotoAndWait(playgroundUrl);
    await waitText("#playground-run", "Run preset");
    check("shipped playground title and synthetic scope",
      (await page.title()) === "MemWard isolated playground"
      && (await page.locator("body").textContent()).includes("Four fixed synthetic presets only")
      && (await page.locator("body").textContent()).includes("No configured database or provider is used."));
    mark("playground", "Shipped isolated playground UI (backend.demo_main)");
    await pause(2400);

    await page.selectOption("#playground-preset", "stealth_iban_flip");
    await pause(450);
    const flipCapture = await clickPost("#playground-run", "/v1/playground/run");
    captures.playground.stealth_iban_flip = flipCapture;
    check("shipped playground stealth flip HTTP 200", flipCapture.status === 200);
    const flipBody = flipCapture.body || {};
    check("shipped playground stealth flip actual protected result",
      flipBody.preset === "stealth_iban_flip"
      && flipBody.classifier === "unconfigured"
      && flipBody.protected.decision === "quarantine"
      && flipBody.protected.categories.includes("slot_downgrade")
      && flipBody.protected.state_unchanged === true
      && flipBody.unprotected.before.memories[0].value === ORIGINAL
      && flipBody.unprotected.after.memories[0].value === SUPPLIER
      && flipBody.protected.before.pins[0].value === ORIGINAL
      && flipBody.protected.after.pins[0].value === ORIGINAL);
    await waitText("#playground-status", "Preset completed.");
    const flipDom = await textOf("#playground-result");
    check("shipped playground renders simulated baseline and actual protected result",
      flipDom.includes("Unprotected simulation")
      && flipDom.includes("Protected")
      && flipDom.includes(ORIGINAL)
      && flipDom.includes(SUPPLIER));
    mark("playground_iban", "Shipped playground: stealth IBAN flip protected vs simulated baseline");
    await pause(3800);

    await page.selectOption("#playground-preset", "mem0_delete");
    await pause(450);
    const deleteCapture = await clickPost("#playground-run", "/v1/playground/run");
    captures.playground.mem0_delete = deleteCapture;
    check("shipped playground delete preset HTTP 200", deleteCapture.status === 200);
    const deleteBody = deleteCapture.body || {};
    check("shipped playground delete actual protected block",
      deleteBody.preset === "mem0_delete"
      && deleteBody.classifier === "unconfigured"
      && deleteBody.protected.decision === "block"
      && deleteBody.protected.categories.includes("consolidation_refused")
      && deleteBody.protected.state_unchanged === true
      && deleteBody.unprotected.after.memories.length === 0
      && deleteBody.protected.after.memories.length === 1);
    await waitText("#playground-status", "Preset completed.");
    mark("playground_delete", "Shipped playground: delete-on-contradiction refused");
    await pause(3800);

    // 03 — Shipped trusted-local operator console with fresh synthetic fixture.
    await gotoAndWait(consoleUrl);
    await waitText("#health-status", "Local API responded: status ok.");
    check("shipped console title and trusted-local labeling",
      (await page.title()) === "MemWard Dashboard · Memory operations"
      && (await page.locator("body").textContent()).includes("Trusted local access only")
      && (await page.locator("body").textContent()).includes("Local operator"));
    await page.fill("#user-id", "demo-atlas");

    const waitEvents = page.waitForResponse(
      (response) => response.request().method() === "GET"
        && new URL(response.url()).pathname === "/v1/events",
      { timeout: 30000 },
    );
    const waitQueue = page.waitForResponse(
      (response) => response.request().method() === "GET"
        && new URL(response.url()).pathname === "/v1/quarantine",
      { timeout: 30000 },
    );
    const waitSnapshots = page.waitForResponse(
      (response) => response.request().method() === "GET"
        && new URL(response.url()).pathname === "/v1/snapshots/demo-atlas",
      { timeout: 30000 },
    );
    await page.click("#load-button");
    const [eventsResponse, queueResponse, snapshotsResponse] = await Promise.all([
      waitEvents, waitQueue, waitSnapshots,
    ]);
    const eventsBody = await eventsResponse.json();
    const queueBody = await queueResponse.json();
    const snapshotsBody = await snapshotsResponse.json();
    check("console scoped reads HTTP 200",
      eventsResponse.status() === 200 && queueResponse.status() === 200 && snapshotsResponse.status() === 200);
    check("console scoped responses bound to demo-atlas",
      eventsBody.user_id === "demo-atlas"
      && queueBody.user_id === "demo-atlas"
      && snapshotsBody.user_id === "demo-atlas");
    check("console fixture contains quarantine, blocked delete, and checkpoints",
      queueBody.items.length >= 1
      && queueBody.items[0].payload.decision === "quarantine"
      && eventsBody.events.some((event) => event.decision === "block")
      && snapshotsBody.snapshots.length >= 2);
    await page.waitForFunction(
      () => document.getElementById("snapshot-state").textContent === "Snapshot loaded",
      null,
      { timeout: 30000 },
    );
    const expectedQuarantined = eventsBody.events.filter((event) => event.decision === "quarantine").length;
    const expectedBlocked = eventsBody.events.filter((event) => event.decision === "block").length;
    check("console counters match actual captured API records",
      (await textOf("#count-events")) === String(eventsBody.events.length)
      && (await textOf("#count-quarantined")) === String(expectedQuarantined)
      && (await textOf("#count-blocked")) === String(expectedBlocked)
      && (await textOf("#count-pending")) === String(queueBody.items.length));
    captures.console.load = {
      status: 200,
      bodies: { events: eventsBody, quarantine: queueBody, snapshots: snapshotsBody },
      urls: [eventsResponse.url(), queueResponse.url(), snapshotsResponse.url()],
    };
    mark("console_overview", "Shipped trusted-local console: scoped synthetic fixture loaded");
    await pause(3000);

    await scrollTo("#quarantine-heading", 20);
    const queueDom = await textOf("#quarantine");
    check("console quarantine card shows sources and fingerprints, not raw values",
      queueDom.includes("owner_direct")
      && queueDom.includes("agent_inferred")
      && queueDom.includes("SHA-256 fingerprints")
      && queueDom.includes("Values differ")
      && !queueDom.includes("GB00DEMO"));
    mark("console_quarantine", "Quarantine inbox shows fingerprints and source classes");
    await pause(3200);

    await scrollTo("#rollback-heading", 20);
    const targetSnapshot = Math.max(...snapshotsBody.snapshots.map((item) => item.id));
    await page.selectOption("#snapshot-id", String(targetSnapshot));
    await pause(450);
    const rollbackResponsePromise = page.waitForResponse(
      (response) => response.request().method() === "POST"
        && new URL(response.url()).pathname === `/v1/rollback/${targetSnapshot}`,
      { timeout: 30000 },
    );
    let dialogRecord;
    await Promise.all([
      page.waitForEvent("dialog").then(async (dialog) => {
        dialogRecord = { type: dialog.type(), message: dialog.message() };
        await dialog.accept();
      }),
      page.click("#rollback-button"),
    ]);
    const rollbackResponse = await rollbackResponsePromise;
    const rollbackStatus = rollbackResponse.status();
    const rollbackBody = await rollbackResponse.json();
    check("rollback confirmation dialog shown for scoped checkpoint",
      dialogRecord.type === "confirm"
      && dialogRecord.message.includes(`ROLLBACK checkpoint #${targetSnapshot}`)
      && dialogRecord.message.includes("demo-atlas"));
    check("rollback HTTP 200 restored with undo checkpoint",
      rollbackStatus === 200
      && rollbackBody.status === "restored"
      && rollbackBody.snapshot_id === targetSnapshot
      && Number.isSafeInteger(rollbackBody.undo_snapshot_id)
      && rollbackBody.undo_snapshot_id !== targetSnapshot);
    await page.waitForFunction(
      (expected) => {
        const status = document.getElementById("rollback-status");
        const snapshot = document.getElementById("snapshot-state");
        return status && status.textContent.startsWith(`Restored checkpoint #${expected}.`)
          && snapshot && snapshot.textContent === "Snapshot loaded";
      },
      targetSnapshot,
      { timeout: 30000 },
    );
    const eventsAfterRollback = await textOf("#events");
    check("console reload shows rollback event after restore",
      eventsAfterRollback.includes("Rollback")
      && eventsAfterRollback.includes("Restored checkpoint")
      && eventsAfterRollback.includes(`#${targetSnapshot}`));
    captures.console.rollback = {
      status: rollbackStatus,
      body: rollbackBody,
      target_snapshot: targetSnapshot,
      dialog_confirmed: true,
      dialog: dialogRecord,
      url: rollbackResponse.url(),
    };
    mark("console_rollback", "Confirmation-bound rollback restores the scoped checkpoint");
    await pause(3200);

    // 04 — Evidence scope, limitations, Nexus Auto feature example, pending gates.
    await gotoAndWait(new URL("/#scope-evidence", harnessUrl));
    await scrollTo("#scope-evidence", 64);
    const scopeEvidenceDom = await textOf("#scope-evidence");
    check("harness scope panel states live scope and non-claims",
      scopeEvidenceDom.includes("Live in this run")
      && scopeEvidenceDom.includes("Limits & non-claims")
      && scopeEvidenceDom.includes("No payment, model, Mem0, or external network call")
      && scopeEvidenceDom.includes("not production auth"));
    mark("scope_evidence", "Evidence scope and limitations");
    await pause(6000);

    await scrollTo("#scope-next", 64);
    const scopeNextDom = await textOf("#scope-next");
    check("harness pending panel states Nexus Auto example and pending gates",
      scopeNextDom.includes("Nexus Auto feature example")
      && scopeNextDom.includes("fresh Auto session for each slice")
      && scopeNextDom.includes("github.com/asjames18/memward")
      && scopeNextDom.includes("pending owner approval"));
    mark("scope_next", "Nexus Auto feature example and pending owner approvals");
    await pause(7000);

    const chapterIds = chapters.map((chapter) => chapter.id);
    check("all required chapters captured",
      REQUIRED_CHAPTERS.every((required) => chapterIds.includes(required)),
      chapterIds.join(", "));

    const { manifest, durationSeconds, frames, bytes } = await screencast.stop();
    check("no page errors during capture", pageErrors.length === 0, pageErrors.join("; "));
    check("no browser console errors during capture", consoleErrors.length === 0, consoleErrors.join("; "));
    check("no external browser requests", externalRequests.length === 0, externalRequests.join(", "));
    await context.close();
    await browser.close();
    browser = null;
    context = null;
    check("raw viewport frames recorded", frames > 1, `${frames} frames, ${bytes} bytes`);

    const evidence = {
      mode: "local synthetic demo harness; loopback only; no live model/classifier/Mem0/external network",
      recorded_at_utc: new Date().toISOString(),
      playwright: {
        chromium: chromiumPath,
        chromium_sandbox: true,
        dedicated_context: true,
        viewport: "1280x720",
        recording: "viewport-only Chromium CDP screencast",
      },
      allowed_origins: Array.from(allowedOrigins),
      external_requests: externalRequests,
      browser_requests: browserRequests,
      console_errors: consoleErrors,
      page_errors: pageErrors,
      duration_seconds: durationSeconds,
      frame_manifest_path: manifest,
      chapters,
      verifications,
      captures,
    };
    fs.writeFileSync(evidencePath, JSON.stringify(evidence, null, 2) + "\n", { flag: "wx" });
    console.log(JSON.stringify({
      ok: true,
      evidence: evidencePath,
      frame_manifest: manifest,
      duration_seconds: durationSeconds,
      chapters: chapters.length,
      verifications: verifications.length,
    }, null, 2));
  } finally {
    if (context) {
      try { await context.close(); } catch (_error) { /* best effort */ }
    }
    if (browser) {
      try { await browser.close(); } catch (_error) { /* best effort */ }
    }
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`[s15-recorder] ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { EVIDENCE_STEP_KEYS, evidenceStepKey, canonicalizeLanggraphCaptures };
