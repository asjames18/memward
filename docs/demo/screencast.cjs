"use strict";

// Store only actual compositor frames. CDP is damage-driven: the encoder later
// holds the most recent frame when the viewport is static, on this same clock.
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const MAX_MS = 120_000;
const MAX_FRAMES = 7_200;
const MAX_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_BYTES = 512 * 1024 * 1024;
const PNG_HEADER = Buffer.from("89504e470d0a1a0a0000000d49484452", "hex");

async function startScreencast(session, dir, abort, now = () => performance.now()) {
  const frames = [];
  const pending = new Set();
  let bytes = 0;
  let acknowledged = 0;
  let origin;
  let failure;
  let storing = true;
  let firstFrame;
  const ready = new Promise((resolve) => { firstFrame = resolve; });
  const fail = (error) => {
    if (failure) return;
    failure = error;
    storing = false;
    firstFrame();
    abort();
  };
  const elapsedMs = () => Math.floor(now() - origin);
  const onFrame = ({ data, sessionId }) => {
    const received = now();
    // Always ACK, including frames already in flight at stop or on failure.
    const ack = session.send("Page.screencastFrameAck", { sessionId });
    pending.add(ack);
    void ack.then(() => { acknowledged += 1; }, fail).finally(() => pending.delete(ack));
    if (!storing) return;
    try {
      origin ??= received;
      const t = Math.floor(received - origin);
      if (t >= MAX_MS || frames.length >= MAX_FRAMES || pending.size > 64) {
        throw new Error("Screencast time, frame, or ACK backlog limit reached");
      }
      // Coalesce arrivals in the same millisecond to a single encoded instant.
      if (frames.length && t <= frames.at(-1).t_ms) return;
      if (typeof data !== "string" || data.length > 4 * Math.ceil(MAX_FRAME_BYTES / 3)) {
        throw new Error("Screencast frame exceeds byte limit");
      }
      const png = Buffer.from(data, "base64");
      if (png.length > MAX_FRAME_BYTES || bytes + png.length > MAX_BYTES) {
        throw new Error("Screencast byte limit reached");
      }
      if (png.length < 33 || !png.subarray(0, 16).equals(PNG_HEADER)
          || png.readUInt32BE(16) !== 1280 || png.readUInt32BE(20) !== 720) {
        throw new Error("Screencast did not supply a 1280x720 PNG viewport frame");
      }
      const file = `${String(frames.length).padStart(5, "0")}.png`;
      fs.writeFileSync(path.join(dir, file), png, { flag: "wx" });
      frames.push({ file, t_ms: t, bytes: png.length });
      bytes += png.length;
      firstFrame();
    } catch (error) {
      fail(error);
    }
  };
  session.on("Page.screencastFrame", onFrame);
  let deadline;
  const startup = setTimeout(() => fail(new Error("Timed out waiting for first viewport frame")), 8000);
  try {
    await session.send("Page.startScreencast", {
      format: "png", maxWidth: 1280, maxHeight: 720, everyNthFrame: 1,
    });
    await ready;
    if (failure) throw failure;
    deadline = setTimeout(() => fail(new Error("Screencast exceeded 120 seconds")),
      MAX_MS - elapsedMs());
    deadline.unref();
  } catch (error) {
    session.off("Page.screencastFrame", onFrame);
    throw error;
  } finally {
    clearTimeout(startup);
  }
  return {
    elapsed: () => elapsedMs() / 1000,
    async stop() {
      const durationMs = elapsedMs();
      storing = false;
      clearTimeout(deadline);
      try {
        if (failure) throw failure;
        await session.send("Page.stopScreencast");
        await Promise.all(pending);
        if (failure) throw failure;
      } finally {
        session.off("Page.screencastFrame", onFrame);
      }
      if (frames.length < 2 || durationMs <= frames.at(-1).t_ms || durationMs > MAX_MS) {
        throw new Error("Invalid or incomplete viewport capture");
      }
      const manifest = path.join(dir, "frames.json");
      fs.writeFileSync(manifest, JSON.stringify({
        version: 1, duration_ms: durationMs, frames, bytes, acknowledged,
      }) + "\n", { flag: "wx" });
      return { manifest, durationSeconds: durationMs / 1000, frames: frames.length, bytes };
    },
  };
}

module.exports = { startScreencast };
