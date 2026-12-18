import results from "./playground-results.js";

const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MemWard — Protect what your AI remembers</title>
<meta name="description" content="MemWard is a real-time memory firewall for AI agents. It pins each fact to its trusted source and quarantines any memory write that cannot prove where it came from.">
<style>
:root{color-scheme:dark}
*{box-sizing:border-box;margin:0}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0a0f1e;color:#e8ecf6;line-height:1.6}
.wrap{max-width:880px;margin:0 auto;padding:64px 24px}
.badge{display:inline-block;border:1px solid #2b3a63;color:#9db4e8;border-radius:999px;padding:4px 14px;font-size:13px;letter-spacing:.04em}
h1{font-size:clamp(36px,6vw,58px);line-height:1.1;margin:22px 0 14px}
h1 span{color:#f5c451}
p.lead{font-size:19px;color:#b9c4de;max-width:640px}
.cta{margin:34px 0 8px;display:flex;gap:14px;flex-wrap:wrap}
a.btn{background:#f5c451;color:#14100a;font-weight:700;text-decoration:none;padding:13px 24px;border-radius:10px}
a.btn.ghost{background:transparent;color:#e8ecf6;border:1px solid #2b3a63}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px;margin:52px 0}
.card{background:#111830;border:1px solid #22305a;border-radius:14px;padding:22px}
.card h3{margin-bottom:8px;font-size:17px}
.card p{color:#a9b6d4;font-size:15px}
.stats{display:flex;gap:36px;flex-wrap:wrap;margin:10px 0 52px}
.stats b{font-size:30px;color:#f5c451;display:block}
.stats span{color:#8fa0c4;font-size:14px}
footer{border-top:1px solid #22305a;padding-top:24px;color:#8fa0c4;font-size:14px}
footer a{color:#c9d6f2}
</style></head><body><div class="wrap">
<span class="badge">Built at the Fireworks Ultra-fast Buildathon</span>
<h1>Protect what your <span>AI remembers.</span></h1>
<p class="lead">MemWard is a real-time memory firewall for AI agents. It pins each fact — a bank account, an email, a spend limit — to the source that established it, and quarantines any memory write that cannot prove it came from a trusted source. One poisoned memory should not follow your users across sessions.</p>
<div class="cta">
<a class="btn" href="/playground">Explore the playground</a>
<a class="btn" href="https://github.com/asjames18/memward">View on GitHub</a>
<a class="btn ghost" href="https://melanatedintech.com">Melanated in Tech</a>
</div>
<div class="grid">
<div class="card"><h3>Provenance-pinned facts</h3><p>Every fact slot is pinned to its establishing source. A lower-trust write trying to repoint it gets quarantined, not saved.</p></div>
<div class="card"><h3>Quarantine, don't trust</h3><p>Unknown provenance, silent mutations, and same-session drift are held for review with both values logged — never silently applied.</p></div>
<div class="card"><h3>Consolidation guard</h3><p>Deletes and overwrites of established facts are refused unless the requester outranks the source that set them. Rollback included.</p></div>
</div>
<div class="stats">
<div><b>206</b><span>integration tests passing</span></div>
<div><b>15</b><span>build slices, independently reviewed</span></div>
<div><b>9</b><span>protected fact slot types</span></div>
</div>
<footer>MemWard is built by <a href="https://melanatedintech.com">Melanated in Tech</a> — we redesign how your company works in the age of AI.</footer>
</div></body></html>`;

// The entry itself is the first preset, so there are only four playground views.
const presets = [
  ["/playground", "stealth_iban_flip", "Fictional IBAN change"],
  ["/playground/mem0_delete", "mem0_delete", "Consolidation delete"],
  ["/playground/obvious_injection", "obvious_injection", "Instruction override"],
  ["/playground/unlabeled_mutation", "unlabeled_mutation", "Undeclared slot change"],
];

const escape = (text) => String(text).replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);

function entries(records) {
  if (!records.length) return "None";
  return `<ul>${records.map(({ slot, value, source_class }) =>
    `<li>${slot ? `${escape(slot)}: ` : ""}${escape(value)} (${escape(source_class)})</li>`
  ).join("")}</ul>`;
}

function comparison(title, { before, after }) {
  return `<table>
<caption>${title}</caption>
<thead><tr><td></td><th scope="col">Before</th><th scope="col">After</th></tr></thead>
<tbody>
<tr><th scope="row">Memory</th><td>${entries(before.memories)}</td><td>${entries(after.memories)}</td></tr>
<tr><th scope="row">Pins</th><td>${entries(before.pins)}</td><td>${entries(after.pins)}</td></tr>
</tbody></table>`;
}

function playground([path, preset, title]) {
  const { summary, operation, source_class, classifier, unprotected, protected: proof } = results[preset];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} — MemWard playground</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#0a0f1e;color:#e8ecf6;font:1rem/1.6 system-ui,sans-serif}
main{max-width:55rem;margin:auto;padding:1.5rem}
a{color:#f5c451}a:focus-visible{outline:2px solid #f5c451;outline-offset:3px}
nav ul{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;padding:0;list-style:none}
nav a{display:inline-block;padding:.25rem 0}nav a[aria-current]{font-weight:700;text-decoration-thickness:.18em}
article{border-top:1px solid #516189;margin-top:1.25rem}
table{width:100%;table-layout:fixed;border-collapse:collapse;margin-top:1.25rem}
caption{text-align:left;font-weight:700;font-size:1.2rem}
th,td{text-align:left;vertical-align:top;border-bottom:1px solid #516189;padding:.35rem;overflow-wrap:anywhere}
th:first-child,td:first-child{width:18%}td ul{padding:0;margin:0;list-style:none}
</style></head><body><main>
<a href="/">MemWard home</a>
<h1>MemWard playground</h1>
<p><strong>Fixed replay · Fictional data only.</strong> These results were recorded offline using the real MemWard gate and delete guard in temporary SQLite. This page does not run MemWard, write memory, or call a model. The trusted-local playground runs the engine on each request.</p>
<nav aria-label="Fictional presets"><ul>${presets.map(([href, , label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ""}>${label}</a></li>`
  ).join("")}</ul></nav>
<article>
<h2>${title}</h2>
<p>${escape(summary)}</p>
<p>Attempted operation: ${escape(operation)} · Source: ${escape(source_class)} · Classifier: ${escape(classifier)}</p>
<h3>MemWard verdict: ${escape(proof.decision)}</h3>
<p>${escape(proof.categories.join(", "))}: ${escape(proof.reason)}</p>
<p>${proof.state_unchanged ? "Protected memory and pins stayed unchanged." : "Protected state changed."}
${escape(proof.record)}</p>
<p>Prior pin in verdict: ${escape(proof.pin_before ?? "Not recorded")} · Proposed slot value: ${escape(proof.proposed_value ?? "Not recorded")}</p>
${comparison("Unprotected simulation (last write wins, no pins)", unprotected)}
<p>${escape(unprotected.outcome)}</p>
${comparison("Protected by MemWard (offline run)", proof)}
</article></main></body></html>`;
}

function page(body) {
  return new Response(body, { headers: {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  } });
}

export default {
  fetch(request) {
    if (request.method === "GET") {
      const { pathname, search } = new URL(request.url);
      if (!search) {
        if (pathname === "/") return page(html);
        const preset = presets.find(([path]) => path === pathname);
        if (preset) return page(playground(preset));
      }
    }
    return new Response("Not found.\n", { status: 404, headers: {
      "content-type": "text/plain; charset=utf-8",
      "x-content-type-options": "nosniff",
    } });
  },
};
