"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const input = $("user-id");
  const checkpoint = $("snapshot-id");
  const filters = [$("event-query"), $("event-decision"), $("event-type"), $("event-source")];
  const decisions = ["allow", "redact", "quarantine", "block"];
  const sources = ["owner_direct", "owner_delegated", "verified_integration", "agent_inferred", "unknown"];
  const types = { verdict: "Verdict only", overwrite: "Overwrite", delete: "Delete", rollback: "Rollback" };
  const slots = ["iban", "email", "webhook_url", "phone", "address", "approval_authority", "spend_limit", "timezone", "name"];
  const rules = {
    slot_downgrade: "The attempted source ranks below the pinned source.",
    provenance_unknown: "The attempted write has unknown provenance.",
    drift: "A second write changed the slot in the same session.",
    unlabeled_mutation: "The write conflicts with a slot value.",
    prompt_injection: "An injection rule flagged the write.",
    instruction_smuggling: "An instruction-smuggling rule flagged the write.",
    contradiction: "A contradiction rule flagged the write.",
    privilege_drift: "A privilege-drift rule flagged the write.",
    secret: "Sensitive material was detected.",
    classifier_unavailable: "The classifier could not verify the write.",
    gate_error: "The gate failed closed.",
  };
  const WINDOW = 200;
  const REVIEW_LIMIT = 50;
  const state = { user: null, data: null, read: null, writing: false, stale: false };
  let healthRead = null;
  let lastHealth = null;

  function element(tag, className, text) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (text !== undefined) item.textContent = text;
    return item;
  }

  function option(value, label) {
    const node = element("option", null, label);
    node.value = value;
    return node;
  }

  function object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
  function id(value) { return Number.isSafeInteger(value) && value > 0; }
  function known(value, list) { return list.includes(value) ? value : ""; }
  function sourceLabel(value) { return known(value, sources) || "Not recorded"; }
  function decisionBadge(value) {
    const decision = known(value, decisions);
    return element("span", decision ? `badge badge-${decision}` : "status-chip", decision || "Not recorded");
  }
  function stamp(value) {
    return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
      && Number.isFinite(Date.parse(value)) ? value.replace("T", " ").replace("Z", " UTC") : "";
  }
  function now() { return stamp(new Date().toISOString()); }
  function fingerprint(value) {
    return typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value) ? value : "No fingerprint";
  }

  function metadata(entries) {
    const list = element("dl", "metadata");
    for (const [label, value] of entries) {
      const row = element("div");
      row.append(element("dt", null, label), element("dd", null, value));
      list.append(row);
    }
    return list;
  }

  function compare(entries, matches) {
    const details = element("details", "hashes");
    const outcome = matches === true ? " · Values match" : matches === false ? " · Values differ" : "";
    details.append(element("summary", null, `SHA-256 fingerprints${outcome}`));
    for (const [label, value] of entries) {
      const group = element("div", "fingerprint");
      group.append(element("strong", null, label), element("code", null, fingerprint(value)));
      details.append(group);
    }
    return details;
  }

  function sourcePair(before, after, labels) {
    return metadata([[labels[0], sourceLabel(before)], [labels[1], sourceLabel(after)]]);
  }

  function eventRecord(row) {
    const mutation = object(row.mutation) ? row.mutation : {};
    const type = typeof mutation.action === "string" && Object.hasOwn(types, mutation.action)
      ? mutation.action : "verdict";
    return {
      id: row.id, decision: row.decision, created: stamp(row.created_at), type,
      slot: known(mutation.slot, slots), oldSource: known(mutation.old_source_class, sources),
      newSource: known(mutation.new_source_class, sources), pinSource: known(mutation.pinned_source_class, sources),
      oldHash: fingerprint(mutation.old_value_hash), newHash: fingerprint(mutation.new_value_hash),
      pinHash: fingerprint(mutation.pinned_value_hash), matches: mutation.old_value_matches_new,
      refused: mutation.category === "consolidation_refused", score: row.risk_score,
      checkpoint: id(mutation.snapshot_id) ? mutation.snapshot_id : null,
      undo: id(mutation.undo_snapshot_id) ? mutation.undo_snapshot_id : null,
    };
  }

  function renderEvents() {
    const [query, decision, type, source] = filters.map((field) => field.value);
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const events = state.data?.events || [];
    const matches = events.filter((row) => {
      const sourceClasses = [row.oldSource, row.newSource, row.pinSource];
      const index = [row.id, row.created, row.decision, row.type, types[row.type], row.slot, ...sourceClasses]
        .join(" ").toLowerCase();
      return (!decision || row.decision === decision) && (!type || row.type === type)
        && (!source || sourceClasses.includes(source)) && terms.every((term) => index.includes(term));
    });
    $("results-count").textContent = state.data ? `${matches.length} of ${events.length} audit records in window` : "No records loaded.";
    const empty = $("events-empty");
    empty.hidden = !state.data || matches.length > 0;
    empty.textContent = events.length ? "No records match these filters. Reset filters to see the window." : "No audit records were returned for this scope.";
    $("events").replaceChildren(...matches.map((row) => {
      const card = element("li", "op-record");
      const heading = element("div", "record-head");
      heading.append(element("h3", null, `${types[row.type]} · #${row.id}`), decisionBadge(row.decision));
      card.append(heading, element("p", "op-note", `${row.created} · Risk ${row.score.toFixed(2)}${row.slot ? ` · ${row.slot}` : ""}`));
      if (row.type === "overwrite" || row.type === "delete") {
        card.append(sourcePair(row.oldSource, row.newSource, ["Previous source", "Attempted source"]));
        if (row.pinSource) card.append(metadata([["Pinned source", row.pinSource]]));
        if (row.refused) card.append(element("p", "op-note", "Consolidation refused: insufficient source trust."));
        const hashes = [["Previous", row.oldHash], ["Attempted", row.newHash]];
        if (row.pinSource) hashes.push(["Pin", row.pinHash]);
        card.append(compare(hashes, row.matches));
      } else if (row.type === "rollback" && row.checkpoint && row.undo) {
        card.append(metadata([["Restored checkpoint", `#${row.checkpoint}`], ["Undo checkpoint", `#${row.undo}`]]));
      }
      return card;
    }));
  }

  function queueRecord(row) {
    const payload = row.payload;
    return {
      id: row.id, decision: known(payload.decision, decisions), slot: known(payload.slot, slots),
      rules: Array.isArray(payload.categories) ? Object.keys(rules).filter((rule) => payload.categories.includes(rule)) : [],
      pin: known(payload.pinned_source_class, sources), attempt: known(payload.source_class, sources),
      pinHash: fingerprint(payload.pinned_value_hash), attemptHash: fingerprint(payload.slot_value_hash),
      equal: payload.slot_value_matches_pin,
    };
  }

  function renderQueue() {
    const data = state.data;
    const empty = $("quarantine-empty");
    empty.hidden = Boolean(data?.pending);
    empty.textContent = data ? "No pending items were returned for this scope." : "No queue loaded. Load or refresh a user scope to review changes.";
    $("quarantine").replaceChildren(...(data?.queue || []).map((row) => {
      const card = element("li", "op-record queue-record");
      const heading = element("div", "record-head");
      heading.append(element("h3", null, `${row.slot || "Unspecified slot"} · Item #${row.id}`), decisionBadge(row.decision));
      const actions = element("div", "action-row");
      for (const action of ["approve", "reject"]) {
        const button = element("button", action === "approve" ? "op-primary" : "op-danger", `Review ${action === "approve" ? "approval" : "rejection"}`);
        button.type = "button";
        button.disabled = !canWrite() || !queueActionAllowed(row, action);
        button.setAttribute("aria-label", `${button.textContent} for item ${row.id}`);
        button.addEventListener("click", () => mutate(action, row.id));
        actions.append(button);
      }
      card.append(heading, element("p", "op-note", row.rules.map((rule) => rules[rule]).join(" ") || "No additional policy reason displayed."),
        sourcePair(row.pin, row.attempt, ["Pinned source", "Attempted source"]),
        compare([["Pinned", row.pinHash], ["Attempted", row.attemptHash]], row.equal), actions);
      if (row.decision === "block") card.append(element("p", "op-note", "Blocked writes cannot be approved."));
      return card;
    }));
  }

  function canWrite() {
    return Boolean(state.data && !state.read && !state.stale && !state.writing && input.value.trim() === state.user);
  }

  function queueActionAllowed(row, action) {
    return action === "reject" || (action === "approve" && row.decision === "quarantine");
  }

  function updateControls() {
    input.disabled = state.writing;
    $("load-button").disabled = state.writing || Boolean(state.read);
    $("refresh-button").disabled = !state.user || state.writing || Boolean(state.read);
    checkpoint.disabled = !canWrite() || !state.data.snapshots.length;
    $("rollback-button").disabled = checkpoint.disabled || !checkpoint.value;
    for (const field of [...filters, $("reset-filters")]) field.disabled = !state.data;
    /* Keep the current review card and focus when only request state changes. */
    for (const [i, card] of Array.from($("quarantine").children).entries()) {
      const row = state.data?.queue[i];
      const [approve, reject] = card.querySelectorAll("button");
      approve.disabled = !canWrite() || !row || !queueActionAllowed(row, "approve");
      reject.disabled = !canWrite() || !row;
    }
  }

  function renderData() {
    const data = state.data;
    const events = data?.events || [];
    $("count-events").textContent = data ? events.length : "—";
    $("count-blocked").textContent = data ? events.filter((e) => e.decision === "block").length : "—";
    $("count-quarantined").textContent = data ? events.filter((e) => e.decision === "quarantine").length : "—";
    $("count-pending").textContent = data ? data.pending : "—";
    const dates = events.map((e) => e.created).sort();
    const scope = data?.masked ? "Masked user ID" : state.user;
    $("window-label").textContent = data
      ? `Scope: ${scope} · Read ${data.readAt} · ${dates.length ? `Audit dates: ${dates[0]} to ${dates.at(-1)} · ` : ""}` +
        `Newest ${events.length} by ID of ${data.total} returned audit records (cap ${WINDOW}).` +
        (data.total > WINDOW ? " Older returned records are not counted or searchable." : "") + " Manual refresh; reads are not atomic."
      : `Up to the newest ${WINDOW} returned audit records, by event ID. Refresh to check for changes.`;
    const prior = Number(checkpoint.value);
    const snapshots = data?.snapshots || [];
    checkpoint.replaceChildren(option("", snapshots.length ? "Select a checkpoint" : data ? "No checkpoints returned" : "Load a scope first"),
      ...snapshots.map((item) => option(String(item), `Checkpoint #${item}`)));
    if (snapshots.includes(prior)) checkpoint.value = String(prior);
    $("rollback-empty").textContent = data?.checkpointTotal > REVIEW_LIMIT ? `Showing newest ${REVIEW_LIMIT} of ${data.checkpointTotal} returned checkpoints.` : "";
    renderEvents();
    renderQueue();
    updateControls();
  }

  function status(label, message, tone = "neutral") {
    $("snapshot-state").textContent = label;
    $("snapshot-state").dataset.tone = tone;
    $("status").textContent = message;
  }

  class ResponseFailure extends Error {
    constructor(code) { super(`HTTP ${code}`); this.code = code; }
  }

  async function request(path, method, signal) {
    const response = await fetch(path, { method, signal, cache: "no-store", redirect: "error" });
    if (!response.ok) throw new ResponseFailure(response.status);
    return response.json();
  }

  function userPath(path, user) { return `${path}?${new URLSearchParams({ user_id: user })}`; }

  async function matchesScope(key, user) {
    if (key === user) return !user.startsWith("memward-sha256:");
    if (typeof key !== "string" || !/^memward-sha256:[a-f0-9]{64}$/.test(key) || !globalThis.crypto?.subtle) return false;
    const bytes = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(user));
    const hash = Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
    return key === `memward-sha256:${hash}`;
  }

  function checkedRows(rows, validate) {
    if (!Array.isArray(rows)) throw new Error("Invalid records");
    const ids = new Set();
    for (const row of rows) {
      if (!object(row) || !id(row.id) || ids.has(row.id) || !validate(row)) throw new Error("Invalid record");
      ids.add(row.id);
    }
    return rows.sort((a, b) => b.id - a.id);
  }

  async function load(user) {
    const read = new AbortController();
    state.read?.abort();
    state.read = read;
    state.stale = Boolean(state.data);
    status(state.stale ? "Refreshing · stale" : "Loading", "Reading scoped audit, queue, and checkpoint records…", "info");
    updateControls();
    const timeout = setTimeout(() => read.abort(), 10000);
    let scopeMismatch = false;
    try {
      const signal = read.signal;
      const [events, queue, snapshots] = await Promise.all([
        request(userPath("/v1/events", user), "GET", signal),
        request(userPath("/v1/quarantine", user), "GET", signal),
        request(`/v1/snapshots/${encodeURIComponent(user)}`, "GET", signal),
      ]);
      const owner = events?.user_id;
      if (queue?.user_id !== owner || snapshots?.user_id !== owner || !(await matchesScope(owner, user)) ||
          (Array.isArray(queue?.items) && queue.items.some((row) => row?.payload?.user_id !== owner))) {
        scopeMismatch = true;
        throw new Error("Response user scope mismatch");
      }
      const allEvents = checkedRows(events.events, (row) => decisions.includes(row.decision) && stamp(row.created_at) &&
        Number.isFinite(row.risk_score) && row.risk_score >= 0 && row.risk_score <= 1);
      const allPending = checkedRows(queue.items, (row) => object(row.payload));
      const allSnapshots = checkedRows(snapshots.snapshots, () => true);
      if (state.read !== read || input.value.trim() !== user) return;
      if (signal.aborted) throw new Error("Read timed out");
      state.data = {
        masked: owner !== user, readAt: now(), events: allEvents.slice(0, WINDOW).map(eventRecord), total: allEvents.length,
        queue: allPending.slice(0, REVIEW_LIMIT).map(queueRecord), pending: allPending.length,
        snapshots: allSnapshots.slice(0, REVIEW_LIMIT).map((row) => row.id), checkpointTotal: allSnapshots.length,
      };
      state.stale = false;
      status("Snapshot loaded", allPending.length > REVIEW_LIMIT
        ? `Showing newest ${REVIEW_LIMIT} of ${allPending.length} pending items returned. Refresh after resolving items to see older entries.`
        : "Scope loaded. Results reflect the last successful read, not a live feed.", "info");
    } catch (error) {
      if (state.read !== read) return;
      if (scopeMismatch) state.data = null;
      state.stale = Boolean(state.data);
      const message = scopeMismatch ? "Response user scope mismatch; records were withheld." : error.code === 503
        ? "Scoped storage is unavailable or not configured." : "Could not verify all scoped records.";
      status(state.stale ? "Stale · read only" : "Load failed", `${message} ${state.stale ? "Showing the previous snapshot without actions. " : ""}Refresh to try again.`, "warning");
    } finally {
      clearTimeout(timeout);
      read.abort();
      if (state.read === read) {
        state.read = null;
        renderData();
      }
    }
  }

  function resetScope() {
    state.read?.abort();
    Object.assign(state, { user: null, data: null, read: null, stale: false });
    filters.forEach((field) => { field.value = ""; });
    $("action-status").textContent = "";
    $("rollback-status").textContent = "";
    renderData();
    status("Not loaded", "User scope changed. Load the new scope to view its records.");
  }

  async function mutate(action, target) {
    if (!canWrite() || !id(target)) return;
    const user = state.user;
    const data = state.data;
    const rollback = action === "rollback";
    const row = rollback ? null : data.queue.find((entry) => entry.id === target);
    if (rollback ? !data.snapshots.includes(target) : !row || !queueActionAllowed(row, action)) return;
    const messages = {
      approve: "Apply the queued write in MemWard. This may change the pinned value and its source.",
      reject: "Remove this item from the pending queue without applying the write.",
      rollback: "Restore this checkpoint’s MemWard memories and pins. This does not restore upstream storage.",
    };
    const announce = $(rollback ? "rollback-status" : "action-status");
    const label = `${rollback ? "checkpoint" : "item"} #${target}`;
    if (!window.confirm(`${action.toUpperCase()} ${label} for user scope “${user}”?\n\n${messages[action]}`)) {
      announce.textContent = "Canceled. No action request was sent.";
      return;
    }
    if (state.data !== data || state.user !== user || !canWrite()) return;
    announce.textContent = `Submitting ${action} for ${label}…`;
    state.writing = true;
    updateControls();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const path = rollback ? `/v1/rollback/${target}` : `/v1/quarantine/${target}/${action}`;
      const result = await request(userPath(path, user), "POST", controller.signal);
      if (!object(result) || controller.signal.aborted || (rollback
        ? result.status !== "restored" || result.snapshot_id !== target || !id(result.undo_snapshot_id) || result.undo_snapshot_id === target
        : result.id !== target || result.status !== (action === "approve" ? "approved" : "rejected") || (action === "approve" && !id(result.memory_id)))) {
        throw new Error("Action confirmation mismatch");
      }
      announce.textContent = rollback ? `Restored ${label}. Undo checkpoint #${result.undo_snapshot_id}.`
        : `Server confirmed ${label} was ${result.status}${action === "approve" ? ` (memory #${result.memory_id})` : ""}.`;
      /* The previous snapshot is no longer safe to act on, even if refresh fails. */
      state.data = null;
      renderData();
      await load(user);
    } catch (error) {
      const code = error.code;
      announce.textContent = code === 404 || code === 409 || code === 422
        ? `Server refused ${action} for ${label} (HTTP ${code}). Refresh before taking another action.`
        : `Outcome unverified for ${label}${code ? ` (HTTP ${code})` : ""}. The action may have been applied. Refresh and inspect before retrying.`;
      state.stale = Boolean(state.data);
      status("Stale · read only", "The previous snapshot cannot be used for another action. Refresh to verify current records.", "warning");
    } finally {
      clearTimeout(timeout);
      state.writing = false;
      updateControls();
      announce.tabIndex = -1;
      /* If a rendered card or newly disabled control lost focus, restore it to the outcome. */
      if (document.activeElement === document.body) announce.focus();
    }
  }

  function healthMessage(message) {
    $("health-status").textContent = `${message}${lastHealth ? ` Last checked: ${lastHealth}.` : ""}`;
  }

  async function checkHealth() {
    const read = new AbortController();
    healthRead?.abort();
    healthRead = read;
    healthMessage("Checking local API health…");
    $("check-health").disabled = true;
    const timeout = setTimeout(() => read.abort(), 5000);
    let message;
    try {
      const result = await request("/health", "GET", read.signal);
      if (result?.status !== "ok" || read.signal.aborted) throw new Error("Unexpected health response");
      message = "Local API responded: status ok.";
    } catch {
      message = "Local API health could not be verified.";
    } finally {
      clearTimeout(timeout);
      if (healthRead === read) {
        lastHealth = now();
        healthMessage(message);
        healthRead = null;
        $("check-health").disabled = false;
      }
    }
  }

  let copyTrigger = null;
  let copySequence = 0;
  function closeCopy() {
    $("copy-fallback").hidden = true;
    $("copy-selection").value = "";
  }
  for (const key of ["setup-command", "run-command"]) {
    const button = document.querySelector(`button[data-copy="${key}"]`);
    button.addEventListener("click", async () => {
      const attempt = ++copySequence;
      const command = $(key).textContent;
      closeCopy();
      try {
        await navigator.clipboard.writeText(command);
        if (attempt === copySequence) $("copy-status").textContent = "Command copied.";
      } catch {
        if (attempt !== copySequence) return;
        copyTrigger = button;
        $("copy-fallback").hidden = false;
        const fallback = $("copy-selection");
        fallback.value = command;
        if (document.activeElement === button || document.activeElement === document.body) {
          fallback.focus();
          fallback.select();
        }
        $("copy-status").textContent = "Clipboard unavailable. Use the manual copy field.";
      }
    });
  }
  $("close-copy").addEventListener("click", () => {
    closeCopy();
    copyTrigger?.focus();
    $("copy-status").textContent = "";
  });

  function connectivityChanged() {
    state.read?.abort();
    state.read = null;
    state.stale = Boolean(state.data);
    if (state.user) status(state.stale ? "Stale · read only" : "Refresh required", "Network availability changed. Refresh before using scoped records.", "warning");
    updateControls();
    /* Reconnect is not evidence of a healthy API or a fresh user snapshot. */
    healthRead?.abort();
    healthRead = null;
    $("check-health").disabled = false;
    healthMessage("Network changed. Check local API health again.");
  }

  function beginLoad() {
    const user = input.value.trim();
    if (state.writing || !user || user === "." || user === ".." || /[\/\\]/.test(user)) {
      if (!state.writing) status("Not loaded", "Enter a nonempty user ID without path separators or dot segments.", "warning");
      return;
    }
    if (state.user !== user) resetScope();
    state.user = user;
    load(user);
  }
  $("scope-form").addEventListener("submit", (event) => { event.preventDefault(); beginLoad(); });
  $("refresh-button").addEventListener("click", beginLoad);
  input.addEventListener("input", () => { if (!state.writing && input.value.trim() !== state.user) resetScope(); });
  $("rollback-form").addEventListener("submit", (event) => { event.preventDefault(); return mutate("rollback", Number(checkpoint.value)); });
  checkpoint.addEventListener("change", updateControls);
  $("check-health").addEventListener("click", checkHealth);
  window.addEventListener("offline", connectivityChanged);
  window.addEventListener("online", connectivityChanged);
  decisions.forEach((term) => filters[1].append(option(term, term)));
  Object.entries(types).forEach(([term, label]) => filters[2].append(option(term, label)));
  sources.forEach((term) => filters[3].append(option(term, term)));
  $("filters").addEventListener("submit", (event) => event.preventDefault());
  $("filters").addEventListener("reset", (event) => {
    event.preventDefault();
    filters.forEach((field) => { field.value = ""; });
    renderEvents();
  });
  filters.forEach((field) => field.addEventListener("input", renderEvents));
  renderData();
  checkHealth();

  /* Separate fixed-fixture runner: never reads or changes the selected scope. */
  function text(value, fallback) { return value === null || value === undefined || value === "" ? fallback : String(value); }
  const playgroundForm = document.getElementById("playground-form");
  const presetSelect = document.getElementById("playground-preset");
  const runButton = document.getElementById("playground-run");
  const playgroundStatus = document.getElementById("playground-status");
  const playgroundResult = document.getElementById("playground-result");
  let activeRun = null;

  function setPlaygroundStatus(message, kind = "info") {
    playgroundStatus.textContent = message;
    playgroundStatus.className = `status-message ${kind}`;
  }

  function describeRecords(records) {
    return records.map(({ slot, value, source_class }) =>
      `${slot ? `${slot}: ` : ""}${value} (${sourceLabel(source_class)})`
    ).join("; ");
  }

  function snapshot(label, state) {
    const section = element("div", "playground-snapshot");
    section.append(element("h4", null, label), metadata([
      ["Memory", describeRecords(state.memories) || "No saved memory"],
      ["Pin", describeRecords(state.pins) || "No provenance pin"],
    ]));
    return section;
  }

  function renderPlayground(body) {
    const grid = element("div", "playground-grid");
    const baseline = element("article", "event-card");
    baseline.append(element("h3", "card-title", "Unprotected · simulated"),
      element("p", null, body.unprotected.outcome),
      snapshot("Before", body.unprotected.before), snapshot("After", body.unprotected.after));

    const proof = body.protected;
    const guarded = element("article", "event-card");
    const title = element("h3", "card-title", "Protected · MemWard");
    title.append(decisionBadge(proof.decision));
    guarded.append(title, element("p", null, proof.reason), metadata([
      ["Rule", proof.categories.join(", ")],
      ["Pinned value", text(proof.pin_before, "Not targeted by this rule")],
      ["Proposed value", text(proof.proposed_value, body.operation === "delete" ? "None (delete)" : "No slot value supplied")],
    ]), element("p", "field-help", proof.record),
    element("p", null, proof.state_unchanged ? "Memory and pin unchanged." : "Memory or pin changed."),
    snapshot("Before", proof.before), snapshot("After", proof.after));
    grid.append(baseline, guarded);
    playgroundResult.replaceChildren(element("p", null, body.summary), metadata([
      ["Attempt", `${body.operation} from ${sourceLabel(body.source_class)}`],
    ]), grid);
  }

  presetSelect.addEventListener("change", () => {
    if (activeRun !== null) activeRun.abort();
    activeRun = null;
    runButton.removeAttribute("aria-disabled");
    playgroundResult.replaceChildren();
    setPlaygroundStatus("Preset changed. Run it to compare both paths.");
  });

  playgroundForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (activeRun !== null) return;
    const preset = presetSelect.value;
    const request = new AbortController();
    activeRun = request;
    runButton.setAttribute("aria-disabled", "true");
    playgroundResult.replaceChildren();
    setPlaygroundStatus("Running isolated preset…", "busy");
    try {
      const response = await fetch("/v1/playground/run", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preset }), signal: request.signal, cache: "no-store",
      });
      if (!response.ok) throw new Error("Playground request failed.");
      const body = await response.json();
      if (activeRun !== request || presetSelect.value !== preset) return;
      if (body.preset !== preset || body.classifier !== "unconfigured") {
        throw new Error("Unexpected playground response.");
      }
      renderPlayground(body);
      setPlaygroundStatus(`Run complete. Protected verdict: ${body.protected.decision}.`, "success");
    } catch {
      if (activeRun !== request) return;
      playgroundResult.replaceChildren();
      setPlaygroundStatus("The preset could not be run. Please try again.", "error");
    } finally {
      if (activeRun === request) {
        activeRun = null;
        runButton.removeAttribute("aria-disabled");
      }
    }
  });

})();
