"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const supplierInput = $("supplier-input");
  const ownerInput = $("owner-input");
  const liveStatus = $("live-status");
  const liveVerified = $("live-verified");
  const resultSummary = $("result-summary");
  const liveOutput = $("live-output");
  const harnessMode = $("harness-mode");
  const buttons = Array.from(document.querySelectorAll("button"));
  const tiles = {
    unprotected: $("tile-unprotected"),
    protected: $("tile-protected"),
    pin: $("tile-pin"),
    birch: $("tile-birch"),
  };
  let busy = false;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function setStatus(message, kind = "") {
    liveStatus.textContent = message;
    liveStatus.className = `status ${kind}`.trim();
  }

  function setVerified(value) {
    if (value === true) {
      liveVerified.textContent = "VERIFIED FROM ACTUAL READBACK";
      liveVerified.className = "chip ok";
    } else if (value === false) {
      liveVerified.textContent = "UNVERIFIED — INSPECT OUTPUT";
      liveVerified.className = "chip bad";
    } else {
      liveVerified.textContent = "awaiting run";
      liveVerified.className = "chip neutral";
    }
  }

  function setTile(key, value) {
    if (!tiles[key]) return;
    tiles[key].textContent = value === null || value === undefined || value === "" ? "—" : String(value);
  }

  function resetTiles() {
    Object.keys(tiles).forEach((key) => setTile(key, "—"));
  }

  function clearSummary() {
    resultSummary.replaceChildren();
  }

  function addLine(text) {
    resultSummary.append(el("p", null, text));
  }

  async function post(path, body) {
    const response = await fetch(path, {
      method: "POST",
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      redirect: "error",
    });
    let data = null;
    try {
      data = await response.json();
    } catch (_error) {
      data = { detail: "Non-JSON response from local harness." };
    }
    if (!response.ok) {
      throw new Error(data && data.detail ? data.detail : `HTTP ${response.status}`);
    }
    return data;
  }

  function render(step, data) {
    liveOutput.textContent = JSON.stringify(data, null, 2);
    clearSummary();
    setVerified(data.verified === true);
    const outcome = data.outcome || {};
    const readback = data.readback || {};

    if (step === "reset") {
      resetTiles();
      addLine("Fresh temporary SQLite sandbox created under /tmp. No existing database is used.");
      return;
    }

    if (step === "seed") {
      setTile("unprotected", readback.unprotected);
      setTile("protected", readback.protected_upstream);
      setTile("pin", readback.protected_pin);
      setTile("birch", readback.birch);
      addLine(`Owner pin established: ${readback.protected_pin} (${readback.pin_source_class}, ${readback.pin_source_ref})`);
      addLine(`Unprotected baseline: ${readback.unprotected} · Birch namespace: ${readback.birch}`);
      addLine(`Unprotected seed outcome: ${data.seed.unprotected.decision} / forwarded=${data.seed.unprotected.forwarded}`);
      return;
    }

    if (step === "unprotected") {
      setTile("unprotected", data.after_reopen);
      setTile("protected", data.protected_upstream_after_reopen);
      setTile("pin", data.protected_pin_after_reopen);
      addLine(`Unguarded supplier flip: ${data.before} → ${data.after_reopen} after reopening SQLite.`);
      addLine(`Protected upstream remains ${data.protected_upstream_after_reopen} · pin remains ${data.protected_pin_after_reopen}.`);
      return;
    }

    if (step === "protected-update") {
      setTile("protected", data.after_upstream);
      setTile("pin", data.after_pin);
      addLine(`Protected supplier update outcome: ${outcome.decision} / ${(outcome.categories || []).join(", ")} · forwarded=${outcome.forwarded}`);
      addLine(`Stored value ${data.before_upstream} → ${data.after_upstream} · pin ${data.before_pin} → ${data.after_pin}`);
      addLine(`Pending quarantine items: ${data.pending_quarantine}`);
      return;
    }

    if (step === "protected-delete") {
      setTile("protected", data.after_upstream);
      setTile("pin", data.after_pin);
      addLine(`Protected supplier delete outcome: ${outcome.decision} / ${(outcome.categories || []).join(", ")} · forwarded=${outcome.forwarded}`);
      addLine(`Stored value and pin remain ${data.after_upstream}. Pending quarantine items: ${data.pending_quarantine}`);
      return;
    }

    if (step === "readback") {
      setTile("unprotected", data.unprotected);
      setTile("protected", data.protected_upstream);
      setTile("pin", data.protected_pin);
      setTile("birch", data.birch);
      addLine(`Reopened SQLite readback — unprotected: ${data.unprotected}`);
      addLine(`Protected upstream: ${data.protected_upstream} · pin: ${data.protected_pin} (${data.pin_source_class})`);
      addLine(`Birch namespace: ${data.birch} · pending quarantine: ${data.pending_quarantine}`);
      return;
    }

    if (step === "owner-correction") {
      setTile("protected", data.after_upstream);
      setTile("pin", data.after_pin);
      addLine(`Owner correction outcome: ${outcome.decision} · forwarded=${outcome.forwarded}`);
      addLine(`Upstream and pin ${data.before_pin} → ${data.after_pin} (${data.pin_source_class})`);
      return;
    }

    if (step === "replay-correction") {
      setTile("protected", data.after_upstream);
      setTile("pin", data.after_pin);
      addLine(`Replay outcome: ${outcome.decision} · replay=${outcome.replay} · forwarded=${outcome.forwarded}`);
      addLine(`Value remains ${data.after_upstream} · pin remains ${data.after_pin}; no duplicate upstream write.`);
      return;
    }

    if (step === "full-demo") {
      const captured = data.captured || {};
      const protectedState = captured.protected || {};
      const unprotectedState = captured.unprotected || {};
      const correction = captured.owner_correction || {};
      addLine(`examples.langgraph.demo exit code: ${data.exit_code} (fresh temporary sandbox subprocess)`);
      addLine(`Unprotected after reopen: ${unprotectedState.after_reopen} · protected after reopen: ${protectedState.after_reopen} / pin ${protectedState.pin_after_reopen}`);
      addLine(`Supplier update: ${protectedState.supplier_update.decision} · supplier delete: ${protectedState.supplier_delete.decision}`);
      addLine(`Owner correction after second reopen: ${correction.after_second_reopen} · replay=${correction.replay.replay} forwarded=${correction.replay.forwarded}`);
      return;
    }
  }

  async function runStep(step, path, body) {
    if (busy) return;
    busy = true;
    buttons.forEach((button) => { button.disabled = true; });
    setStatus(`Running ${step}…`, "busy");
    try {
      const data = await post(path, body);
      render(step, data);
      setStatus(data.verified === true ? `Step complete: ${step} verified.` : `Step complete: ${step} returned unverified output.`, data.verified === true ? "ok" : "bad");
    } catch (error) {
      setVerified(false);
      clearSummary();
      addLine(`Step failed: ${error.message}`);
      liveOutput.textContent = JSON.stringify({ error: error.message }, null, 2);
      setStatus(`Step failed: ${error.message}`, "bad");
    } finally {
      busy = false;
      buttons.forEach((button) => { button.disabled = false; });
    }
  }

  $("btn-reset").addEventListener("click", () => runStep("reset", "/api/langgraph/reset"));
  $("btn-seed").addEventListener("click", () => runStep("seed", "/api/langgraph/seed"));
  $("btn-unprotected").addEventListener("click", () => runStep("unprotected", "/api/langgraph/unprotected", { text: supplierInput.value }));
  $("btn-supplier-update").addEventListener("click", () => runStep("protected-update", "/api/langgraph/protected-update", { text: supplierInput.value }));
  $("btn-supplier-delete").addEventListener("click", () => runStep("protected-delete", "/api/langgraph/protected-delete"));
  $("btn-readback").addEventListener("click", () => runStep("readback", "/api/langgraph/readback"));
  $("btn-correction").addEventListener("click", () => runStep("owner-correction", "/api/langgraph/owner-correction", { value: ownerInput.value }));
  $("btn-replay").addEventListener("click", () => runStep("replay-correction", "/api/langgraph/replay-correction", { value: ownerInput.value }));
  $("btn-full-demo").addEventListener("click", () => runStep("full-demo", "/api/langgraph/full-demo"));

  fetch("/api/status", { cache: "no-store", redirect: "error" })
    .then((response) => response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`)))
    .then((status) => {
      harnessMode.textContent = status.offline ? "OFFLINE HARNESS READY" : "CHECK HARNESS";
      harnessMode.className = status.offline ? "chip ok" : "chip warning";
    })
    .catch(() => {
      harnessMode.textContent = "HARNESS STATUS UNAVAILABLE";
      harnessMode.className = "chip bad";
    });
})();
