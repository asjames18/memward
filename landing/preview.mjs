// Loopback-only preview of the Worker handler, without Wrangler or Cloudflare.
import { createServer } from "node:http";
import worker from "./src/index.js";

const origin = "http://127.0.0.1:8787";
createServer(async (req, res) => {
  // The Worker rejects all non-GETs. Never forward headers or bodies.
  const target = req.url.startsWith("/") ? req.url : "/not-found";
  const response = worker.fetch(new Request(origin + target, { method: req.method === "GET" ? "GET" : "POST" }));
  res.writeHead(response.status, Object.fromEntries(response.headers));
  res.end(req.method === "HEAD" ? undefined : await response.text());
}).listen(8787, "127.0.0.1", () => console.log(`Preview: ${origin}/`));
