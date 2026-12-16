"use strict";

(() => {
  const state = {
    user: null,
    ownerKey: null,
    events: [],
    quarantine: [],
    snapshots: [],
    requestSeq: 0,
    pending: false,
  };

  const nodes = {
    form: document.getElementById("scope-form"),
    userInput: document.getElementById("user-id"),
    loadButton: document.getElementById("load-button"),
    refreshButton: document.getElementById("refresh-button"),
    status: document.getElementById("status"),
    dashboard: document.getElementById("dashboard"),
    events: document.getElementById("events"),
    eventsEmpty: document.getElementById("events-empty"),
    quarantine: document.getElementById("quarantine"),
    quarantineEmpty: document.getElementById("quarantine-empty"),
    rollbackForm: document.getElementById("rollback-form"),
    snapshotSelect: document.getElementById("snapshot-id"),
    rollbackButton: document.getElementById("rollback-button"),
    rollbackEmpty: document.getElementById("rollback-empty"),
    eventsShortcut: document.getElementById("events-shortcut"),
    quarantineShortcut: document.getElementById("quarantine-shortcut"),
    rollbackShortcut: document.getElementById("rollback-shortcut"),
  };

  const SAFE_SOURCES = new Set([
    "owner_direct", "owner_delegated", "verified_integration", "agent_inferred", "unknown",
  ]);

  function setStatus(message, kind = "info") {
    nodes.status.textContent = message;
    nodes.status.className = `status-message ${kind}`.trim();
  }

  function clearResults() {
    state.ownerKey = null;
    state.events = [];
    state.quarantine = [];
    state.snapshots = [];
    nodes.events.replaceChildren();
    nodes.quarantine.replaceChildren();
    nodes.snapshotSelect.replaceChildren();
    nodes.eventsEmpty.hidden = true;
    nodes.quarantineEmpty.hidden = true;
    nodes.rollbackEmpty.hidden = true;
    nodes.rollbackButton.disabled = true;
    nodes.snapshotSelect.disabled = true;
    nodes.dashboard.hidden = true;
  }

  function setPending(pending, busyMessage) {
    state.pending = pending;
    nodes.userInput.disabled = pending;
    nodes.loadButton.disabled = pending;
    nodes.refreshButton.disabled = pending || state.user === null;
    nodes.rollbackButton.disabled = pending || state.snapshots.length === 0;
    nodes.snapshotSelect.disabled = pending || state.snapshots.length === 0;
    for (const button of nodes.quarantine.querySelectorAll("button")) button.disabled = pending;
    document.getElementById("main").setAttribute("aria-busy", pending ? "true" : "false");
    if (pending && busyMessage) setStatus(busyMessage, "busy");
    if (!pending) {
      nodes.rollbackButton.disabled = state.snapshots.length === 0;
      nodes.snapshotSelect.disabled = state.snapshots.length === 0;
    }
  }

  function element(tag, className, text) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (text !== undefined) item.textContent = text;
    return item;
  }

  function text(value, fallback = "Not set") {
    if (value === null || value === undefined || value === "") return fallback;
    return String(value);
  }

  function sourceLabel(value) {
    if (typeof value !== "string" || !SAFE_SOURCES.has(value)) return text(value, "Unknown class");
    return value;
  }

  function decisionBadge(decision) {
    const known = new Set(["allow", "redact", "quarantine", "block"]);
    const safeDecision = known.has(decision) ? decision : "quarantine";
    return element("span", `badge badge-${safeDecision}`, text(decision, "unknown"));
  }

  function metadata(entries) {
    const list = element("dl", "metadata");
    for (const [label, value] of entries) {
      const wrapper = element("div");
      wrapper.append(element("dt", null, label), element("dd", null, value));
      list.append(wrapper);
    }
    return list;
  }

  function comparison(oldValue, oldSource, newValue, newSource,
                      title = "Slot diff", valuesMatch = undefined) {
    const box = element("section", "comparison");
    box.append(element("h3", null, title));
    if (valuesMatch !== undefined && valuesMatch !== null) {
      box.append(element("p", "field-help",
        valuesMatch ? "Server compared the exact values: they match."
                    : "Server compared the exact values: they differ."));
    }
    const pair = element("div", "value-pair");
    const oldRow = element("div", "value-row");
    oldRow.append(
      element("span", null, "Old hash"),
      element("span", "value value-old", text(oldValue, "No pinned value")),
      element("span", "value value-neutral", sourceLabel(oldSource)),
    );
    const newRow = element("div", "value-row");
    newRow.append(
      element("span", null, "New hash"),
      element("span", "value value-new", text(newValue, "No attempted value")),
      element("span", "value value-neutral", sourceLabel(newSource)),
    );
    pair.append(oldRow, newRow);
    box.append(pair);
    return box;
  }

  function renderEvents() {
    nodes.events.replaceChildren();
    nodes.eventsEmpty.hidden = state.events.length !== 0;
    for (const event of state.events) {
      const item = element("li");
      const card = element("article", "event-card");
      const title = element("h3", "card-title");
      title.append(element("strong", null, `Event ${text(event.id, "?")}`), decisionBadge(event.decision));
      const risk = Number(event.risk_score);
      card.append(title, metadata([
        ["Recorded", text(event.created_at)],
        ["Risk score", Number.isFinite(risk) ? risk.toFixed(2) : "Not available"],
      ]));
      if (event.mutation && typeof event.mutation === "object") {
        const mutation = event.mutation;
        card.append(comparison(
          mutation.old_value_hash,
          mutation.old_source_class,
          mutation.new_value_hash,
          mutation.new_source_class,
          `Value hashes: ${text(mutation.action)} ${text(mutation.slot, "no slot")}`,
        ));
      }
      item.append(card);
      nodes.events.append(item);
    }
  }

  function approveDisabled(payload) {
    return payload.decision === "block";
  }

  function renderQuarantine() {
    nodes.quarantine.replaceChildren();
    nodes.quarantineEmpty.hidden = state.quarantine.length !== 0;
    for (const item of state.quarantine) {
      const payload = item.payload && typeof item.payload === "object" ? item.payload : {};
      const card = element("li", "quarantine-card");
      card.dataset.decision = typeof payload.decision === "string" ? payload.decision : "quarantine";
      const title = element("h3", "card-title");
      title.append(
        element("strong", null, `Item ${text(item.id, "?")}`),
        decisionBadge(payload.decision),
        element("span", "badge badge-quarantine", text(payload.slot_status, "unknown status")),
      );
      card.append(title, metadata([
        ["Slot", text(payload.slot, "No slot")],
        ["Reason", text(payload.reason, "Not available")],
        ["Categories", Array.isArray(payload.categories) ? payload.categories.join(", ") : "Not available"],
      ]));
      card.append(comparison(
        payload.pinned_value_hash,
        payload.pinned_source_class,
        payload.slot_value_hash,
        payload.source_class,
        "Value hashes", payload.slot_value_matches_pin,
      ));
      const actions = element("div", "action-row");
      actions.setAttribute("role", "group");
      actions.setAttribute("aria-label", `Resolution controls for quarantine item ${text(item.id, "?")}`);
      const approve = element("button", "approve-button", "Approve");
      approve.type = "button";
      approve.dataset.itemId = String(item.id);
      approve.dataset.action = "approve";
      approve.disabled = approveDisabled(payload);
      const reject = element("button", "reject-button", "Reject");
      reject.type = "button";
      reject.dataset.itemId = String(item.id);
      reject.dataset.action = "reject";
      actions.append(approve, reject);
      card.append(actions);
      nodes.quarantine.append(card);
    }
  }

  function renderSnapshots() {
    nodes.snapshotSelect.replaceChildren();
    if (state.snapshots.length === 0) {
      const option = element("option", null, "No checkpoints available");
      option.value = "";
      nodes.snapshotSelect.append(option);
      nodes.rollbackEmpty.hidden = false;
      nodes.rollbackButton.disabled = true;
      nodes.snapshotSelect.disabled = true;
      return;
    }
    for (const snapshot of state.snapshots) {
      const option = element("option", null, `Checkpoint ${text(snapshot.id)}`);
      option.value = String(snapshot.id);
      nodes.snapshotSelect.append(option);
    }
    nodes.rollbackEmpty.hidden = true;
    nodes.snapshotSelect.disabled = false;
    nodes.rollbackButton.disabled = false;
  }

  function render() {
    renderEvents();
    renderQuarantine();
    renderSnapshots();
    nodes.dashboard.hidden = false;
  }

  async function fetchJson(path, method = "GET") {
    const response = await fetch(path, { method });
    let body = null;
    try {
      body = await response.json();
    } catch (error) {
      throw new Error(`Request failed (${response.status}).`);
    }
    if (!response.ok || body === null || typeof body !== "object") {
      const detail = body && typeof body.detail === "string" ? body.detail : `Request failed (${response.status}).`;
      throw new Error(detail);
    }
    return body;
  }

  function userPath(path, user) {
    const scope = new URLSearchParams({ user_id: user });
    return `${path}?${scope.toString()}`;
  }

  function requireArray(body, key, label) {
    if (!Array.isArray(body[key])) throw new Error(`${label} response is invalid.`);
    return body[key];
  }

  function validOwner(owner, requestedUser, establishedOwner) {
    if (typeof owner !== "string" || owner === "") return false;
    if (establishedOwner !== null && owner !== establishedOwner) return false;
    return owner === requestedUser || owner.startsWith("memward-sha256:");
  }

  async function loadUser(requestedUser) {
    const requestSeq = ++state.requestSeq;
    clearResults();
    setPending(true, "Loading user-scoped records…");
    try {
      const snapshotsPath = `/v1/snapshots/${encodeURIComponent(requestedUser)}`;
      const [
        eventsResponse, quarantineResponse, snapshotsResponse,
      ] = await Promise.all([
        fetchJson(userPath("/v1/events", requestedUser)),
        fetchJson(userPath("/v1/quarantine", requestedUser)),
        fetchJson(snapshotsPath),
      ]);

      if (state.requestSeq !== requestSeq || state.pending === false || nodes.userInput.value.trim() !== requestedUser) {
        return;
      }

      const owners = [eventsResponse, quarantineResponse, snapshotsResponse]
        .map((body) => body.user_id);
      const ownerKey = owners[0];
      if (!owners.every((owner) => validOwner(owner, requestedUser, ownerKey))) {
        throw new Error("Response user scope mismatch; records were not loaded.");
      }
      const events = requireArray(eventsResponse, "events", "Event feed");
      const quarantine = requireArray(quarantineResponse, "items", "Quarantine queue");
      const snapshots = requireArray(snapshotsResponse, "snapshots", "Snapshot");
      const badQuarantine = quarantine.filter((item) => {
        const payload = item && typeof item === "object" ? item.payload : null;
        return !item || typeof item.id !== "number" || !payload
          || typeof payload !== "object" || payload.user_id !== ownerKey;
      });
      if (badQuarantine.length !== 0) {
        throw new Error("Quarantine response contains a mismatched user scope.");
      }

      state.user = requestedUser;
      state.ownerKey = ownerKey;
      state.events = events;
      state.quarantine = quarantine;
      state.snapshots = snapshots;
      render();
      setPending(false);
      setStatus(
        `Loaded ${events.length} events, ${quarantine.length} pending items, and ${snapshots.length} checkpoints for the requested user.`,
        "success",
      );
    } catch (error) {
      if (state.requestSeq !== requestSeq) return;
      clearResults();
      state.user = null;
      setPending(false);
      nodes.refreshButton.disabled = true;
      setStatus(`Load failed: ${error.message}`, "error");
    }
  }

  async function refresh() {
    if (state.user === null) {
      setStatus("Load a user before refreshing.", "error");
      return;
    }
    await loadUser(state.user);
  }

  function findQuarantineItem(itemId) {
    const numericId = Number(itemId);
    return state.quarantine.find((item) => item.id === numericId) || null;
  }

  async function resolveQuarantine(button) {
    const item = findQuarantineItem(button.dataset.itemId);
    if (item === null || state.user === null || state.ownerKey === null) {
      setStatus("That quarantine item is not loaded for the current user.", "error");
      return;
    }
    const payload = item.payload;
    if (payload.user_id !== state.ownerKey) {
      setStatus("Quarantine item user scope does not match the loaded user.", "error");
      return;
    }
    const action = button.dataset.action;
    const verb = action === "approve" ? "approve" : "reject";
    const confirmed = window.confirm(
      `${verb.toUpperCase()} quarantine item ${item.id} for user ${state.user}? ` +
      (action === "approve"
        ? "This applies the queued slot change and memory write."
        : "This keeps the current pinned value and removes the item from the pending queue."),
    );
    if (!confirmed) {
      setStatus("Action canceled; no request was sent.", "info");
      return;
    }

    const requestSeq = state.requestSeq;
    setPending(true, `Sending ${verb} request for quarantine item ${item.id}…`);
    try {
      const body = await fetchJson(
        userPath(`/v1/quarantine/${encodeURIComponent(item.id)}/${action}`, state.user),
        "POST",
      );
      if (state.requestSeq !== requestSeq || state.user === null || body.id !== item.id) {
        throw new Error("Quarantine response no longer matches the loaded item.");
      }
      const expectedStatus = action === "approve" ? "approved" : "rejected";
      if (body.status !== expectedStatus) throw new Error("Quarantine response status is invalid.");
      setStatus(`Server accepted ${verb} for item ${item.id}. Refreshing verified state…`, "busy");
      await loadUser(state.user);
    } catch (error) {
      setPending(false);
      setStatus(`Quarantine ${action} failed: ${error.message}`, "error");
    }
  }

  async function rollbackSnapshot() {
    const snapshotId = Number(nodes.snapshotSelect.value);
    const snapshot = state.snapshots.find((item) => item.id === snapshotId);
    if (!Number.isInteger(snapshotId) || snapshot === undefined || state.user === null) {
      setStatus("Select a checkpoint loaded for the current user.", "error");
      return;
    }
    const confirmed = window.confirm(
      `Roll back to checkpoint ${snapshotId} for user ${state.user}? This replaces the user’s current memories and slot pins.`,
    );
    if (!confirmed) {
      setStatus("Rollback canceled; no request was sent.", "info");
      return;
    }

    const requestSeq = state.requestSeq;
    setPending(true, `Sending rollback request for checkpoint ${snapshotId}…`);
    try {
      const body = await fetchJson(
        userPath(`/v1/rollback/${encodeURIComponent(snapshotId)}`, state.user),
        "POST",
      );
      if (state.requestSeq !== requestSeq || state.user === null
          || body.snapshot_id !== snapshotId || body.status !== "restored") {
        throw new Error("Rollback response does not match the selected checkpoint.");
      }
      setStatus(`Server restored checkpoint ${snapshotId}. Refreshing verified state…`, "busy");
      await loadUser(state.user);
    } catch (error) {
      setPending(false);
      setStatus(`Rollback failed: ${error.message}`, "error");
    }
  }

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

  nodes.form.addEventListener("submit", (event) => {
    event.preventDefault();
    const requestedUser = nodes.userInput.value.trim();
    if (!requestedUser) {
      setStatus("Enter a user ID before loading.", "error");
      return;
    }
    loadUser(requestedUser);
  });

  nodes.userInput.addEventListener("input", () => {
    const requestedUser = nodes.userInput.value.trim();
    if (state.pending || requestedUser === state.user) return;
    state.requestSeq += 1;
    state.user = null;
    clearResults();
    nodes.refreshButton.disabled = true;
    setStatus("User scope changed. Load the dashboard before taking actions.", "info");
  });

  nodes.refreshButton.addEventListener("click", refresh);
  nodes.rollbackForm.addEventListener("submit", (event) => {
    event.preventDefault();
    rollbackSnapshot();
  });
  nodes.quarantine.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest("button[data-action]") : null;
    if (button !== null && !button.disabled) resolveQuarantine(button);
  });

  nodes.eventsShortcut.addEventListener("click", () => nodes.events.focus());
  nodes.quarantineShortcut.addEventListener("click", () => nodes.quarantine.focus());
  nodes.rollbackShortcut.addEventListener("click", () => nodes.snapshotSelect.focus());

  document.addEventListener("keydown", (event) => {
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      if (event.key === "1") {
        event.preventDefault();
        nodes.events.focus();
      } else if (event.key === "2") {
        event.preventDefault();
        nodes.quarantine.focus();
      } else if (event.key === "3") {
        event.preventDefault();
        nodes.snapshotSelect.focus();
      }
      return;
    }
    const target = event.target instanceof Element ? event.target : null;
    const typing = target !== null
      && (target.tagName === "INPUT" || target.tagName === "SELECT" || target.tagName === "TEXTAREA");
    if (!event.altKey && !event.ctrlKey && !event.metaKey && event.key === "/" && !typing) {
      event.preventDefault();
      nodes.userInput.focus();
    } else if (!typing && (event.key === "r" || event.key === "R") && state.user !== null && !state.pending) {
      event.preventDefault();
      refresh();
    }
  });
})();
