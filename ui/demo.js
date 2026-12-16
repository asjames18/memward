"use strict";

(() => {
  const form = document.getElementById("playground-form");
  const presetSelect = document.getElementById("playground-preset");
  const runButton = document.getElementById("playground-run");
  const statusNode = document.getElementById("playground-status");
  const resultNode = document.getElementById("playground-result");
  let activeRun = 0;

  function status(message, kind = "info") {
    statusNode.textContent = message;
    statusNode.className = `status-message ${kind}`.trim();
  }

  function text(value, fallback = "Not available") {
    return value === null || value === undefined || value === "" ? fallback : String(value);
  }

  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function records(records) {
    return records.map((row) =>
      `${row.slot ? `${row.slot}: ` : ""}${text(row.value)} (${text(row.source_class)})`
    ).join("; ") || "None";
  }

  function snapshot(label, state) {
    const section = element("div", "playground-snapshot");
    section.append(element("h4", null, label));
    section.append(element("p", null, `Memory: ${records(state.memories)}`));
    section.append(element("p", null, `Pin: ${records(state.pins)}`));
    return section;
  }

  async function run(event) {
    event.preventDefault();
    const request = ++activeRun;
    const preset = presetSelect.value;
    runButton.disabled = true;
    presetSelect.disabled = true;
    status(`Running ${preset}…`, "busy");
    resultNode.replaceChildren();
    try {
      const response = await fetch("/v1/playground/run", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({preset}), cache: "no-store",
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body = await response.json();
      if (request !== activeRun) return;
      const protectedBox = element("article", "event-card");
      protectedBox.append(element("h3", "card-title", "Protected"),
        element("p", null, text(body.protected.reason)),
        element("p", null, body.protected.state_unchanged
          ? "Memory and pin unchanged." : "State change detected."),
        snapshot("Before", body.protected.before), snapshot("After", body.protected.after));
      const baseline = element("article", "event-card");
      baseline.append(element("h3", "card-title", "Unprotected simulation"),
        element("p", null, text(body.unprotected.outcome)),
        snapshot("Before", body.unprotected.before), snapshot("After", body.unprotected.after));
      const grid = element("div", "playground-grid");
      grid.append(baseline, protectedBox);
      resultNode.append(element("p", null, text(body.summary)), grid);
      status("Preset completed.", "success");
    } catch (_error) {
      if (request === activeRun) status("The preset could not be completed.", "error");
    } finally {
      runButton.disabled = false;
      presetSelect.disabled = false;
    }
  }

  form.addEventListener("submit", run);
})();
