import results from "./playground-results.js";

const escape = (text) => String(text).replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char]);

const theme = `
:root{color-scheme:dark;--bg:#0b111c;--panel:#121e2e;--inset:#0e1724;--line:#30445b;--text:#eff5fc;--muted:#adbed1;--cyan:#8edcff;--gold:#ffda91;--mono:ui-monospace,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;color:var(--text);background:radial-gradient(ellipse 54rem 36rem at 85% 0%,#162b43,transparent),var(--bg);font:1rem/1.55 system-ui,-apple-system,Segoe UI,sans-serif}
h1,h2,h3,p,dl,dd,figure{margin:0}
h1,h2,h3{line-height:1.1;letter-spacing:-.025em}
a{color:var(--cyan);text-underline-offset:.2em}
a:focus-visible{outline:3px solid var(--gold);outline-offset:3px}
.shell{width:min(72rem,100% - 2 * clamp(1rem,4vw,2.5rem));margin-inline:auto}
.bar{border-bottom:1px solid var(--line);background:#0b1420}
.bar .shell{display:flex;align-items:center;justify-content:space-between;gap:.75rem;min-height:3.75rem}
.wordmark{display:inline-flex;align-items:center;gap:.55rem;min-height:2.75rem;color:var(--text);font-weight:780;text-decoration:none}
a.wordmark:hover{text-decoration:underline}
.mark{display:grid;place-items:center;width:1.8rem;height:2rem;clip-path:polygon(50% 0,100% 15%,94% 72%,50% 100%,6% 72%,0 15%);color:#0b2135;background:var(--cyan);font:800 .9rem var(--mono)}
.label{color:var(--cyan);font:700 .75rem/1.4 var(--mono);letter-spacing:.09em;text-transform:uppercase}
.flag{width:fit-content;border:1px solid #735d3b;border-radius:999px;background:#302619;color:var(--gold);padding:.24rem .65rem;font-size:.76rem;font-weight:720}
.panel{min-width:0;border:1px solid var(--line);border-radius:.9rem;background:var(--panel)}
footer{display:flex;justify-content:space-between;flex-wrap:wrap;gap:.4rem 1.5rem;border-top:1px solid var(--line);color:var(--muted);font-size:.85rem;padding:1.15rem 0 1.6rem}
`;

const mark = '<span class="mark" aria-hidden="true">M</span>';
const ibanExample = results.stealth_iban_flip.protected;
const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MemWard — Protect what your AI remembers</title>
<meta name="description" content="MemWard is a provenance-aware memory firewall for AI agents. See how it handles a lower-trust attempt to replace a pinned fact in a recorded fictional replay.">
<style>
${theme}
.hero{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);align-items:center;gap:clamp(1.25rem,5vw,4.5rem);padding:clamp(2rem,6vw,5rem) 0 clamp(1.75rem,4vw,3rem)}
.hero h1{font-size:clamp(2.35rem,5.3vw,4.75rem);font-weight:800;letter-spacing:-.06em;margin:.55rem 0 .9rem;text-wrap:balance}
.hero h1 span{color:var(--cyan)}
.lead{font-size:clamp(1rem,2vw,1.16rem);color:var(--muted);max-width:50ch}
.actions{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem 1.15rem;margin-top:1.35rem}
.actions a{display:inline-flex;align-items:center;min-height:3rem;font-weight:690}
.actions .primary{padding:.65rem 1rem;border-radius:.55rem;background:var(--cyan);color:#081725;text-decoration:none}
.primary:hover{background:#bdeaff}
.proof{border-top:2px solid var(--cyan);padding:clamp(.95rem,2.5vw,1.5rem);box-shadow:0 18px 42px #05091066}
.proof figcaption{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.45rem;margin-bottom:.85rem}
.proof h2{font-size:clamp(1.2rem,2.4vw,1.65rem);margin-bottom:.85rem}
.proof dl{border:1px solid var(--line);background:var(--inset);border-radius:.55rem}
.proof dl div{padding:.6rem .75rem;display:grid;gap:.15rem}
.proof dl div+div{border-top:1px solid var(--line)}
.proof dt{font-size:.82rem;font-weight:650;color:var(--muted)}
.proof dd{font:700 clamp(.77rem,1.75vw,1rem)/1.5 var(--mono);overflow-wrap:anywhere}
.proof dl div+div dd,.proof strong{color:var(--gold)}
.proof p{color:var(--muted);font-size:.88rem;margin-top:.8rem}
.stats{display:grid;grid-template-columns:1fr 1fr;border-block:1px solid var(--line);margin-bottom:1.45rem}
.stats div{padding:.85rem .85rem .85rem 0;color:var(--muted);font-size:.88rem}
.stats div+div{border-left:1px solid var(--line);padding-left:1rem}
.stats strong{display:block;color:var(--text);font-size:1.12rem}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.8rem;margin:.75rem 0 1.75rem}
.card{padding:1rem}
.card h3{font-size:1.04rem;margin-bottom:.42rem}
.card p{font-size:.92rem;color:var(--muted)}
@media(max-width:46rem){.hero,.grid{grid-template-columns:minmax(0,1fr)}}
</style></head><body>
<header class="bar"><div class="shell"><span class="wordmark">${mark} MemWard</span><span class="label">Memory firewall</span></div></header>
<main class="shell">
<section class="hero" aria-labelledby="hero-title">
<div><p class="label">Provenance-aware memory</p>
<h1 id="hero-title">Protect what your <span>AI remembers.</span></h1>
<p class="lead">MemWard tracks which source established a fact and checks later changes against that source. See what happens when an inferred update tries to replace a payout account set by its owner.</p>
<div class="actions">
<a class="primary" href="/playground">Explore the playground</a>
<a href="https://github.com/asjames18/memward">View on GitHub</a>
</div></div>
<figure class="proof panel" aria-labelledby="proof-title">
<figcaption><span class="label">Recorded offline</span><span class="flag">Fictional data</span></figcaption>
<h2 id="proof-title">One digit changed. The pin didn’t.</h2>
<dl>
<div><dt>Payout IBAN set by the owner</dt><dd>${escape(ibanExample.pin_before)}</dd></div>
<div><dt>Payout IBAN proposed by the agent</dt><dd>${escape(ibanExample.proposed_value)}</dd></div>
</dl>
<p><strong>Update quarantined.</strong> Without the guard, the simulation saved the new IBAN. MemWard kept the original memory and pin.</p>
</figure>
</section>
<div class="stats">
<div><strong>211 combined Python tests</strong> Core and optional framework suites</div>
<div><strong>2 framework examples</strong> LangGraph and Pydantic AI</div>
</div>
<section aria-labelledby="policy-title"><h2 id="policy-title" class="label">How the guard works</h2>
<div class="grid">
<div class="card panel"><h3>Pin facts to their sources</h3><p>Protected facts, like payout accounts, retain the source that established them. Lower-trust replacements are held for review.</p></div>
<div class="card panel"><h3>Surface undeclared changes</h3><p>If a write changes a pinned value without declaring the slot it affects, MemWard can quarantine the change rather than apply it silently.</p></div>
<div class="card panel"><h3>Guard against unsafe deletes</h3><p>Deleting memory requires a known source with at least as much trust as the record and any associated pin. An allowed delete leaves the pin intact.</p></div>
</div></section>
</main>
<footer class="shell"><span>Built by <a href="https://melanatedintech.com">Melanated in Tech</a></span><span>Fireworks Ultra-fast Buildathon</span></footer>
</body></html>`;

// The entry itself is the first preset, so there are only four playground views.
const presets = [
  ["/playground", "stealth_iban_flip", "Fictional IBAN change", "MemWard kept the original payout IBAN."],
  ["/playground/mem0_delete", "mem0_delete", "Consolidation delete", "MemWard refused to delete the saved timezone."],
  ["/playground/obvious_injection", "obvious_injection", "Instruction override", "MemWard blocked the override and kept the saved timezone."],
  ["/playground/unlabeled_mutation", "unlabeled_mutation", "Undeclared slot change", "MemWard held the undeclared timezone change for review."],
];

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

function playground([path, preset, title, verdict]) {
  const { summary, operation, source_class, classifier, unprotected, protected: proof } = results[preset];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} — MemWard playground</title>
<style>
${theme}
.replay{padding:clamp(1rem,3vw,2rem) 0}
.replay-header{display:grid;gap:.55rem}
.replay-header h1{font-size:clamp(1.85rem,4vw,3.15rem)}
.replay-header p:not(.flag){color:var(--muted);max-width:79ch;font-size:.9rem}
.presets{margin:1rem 0}
.presets ul{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.45rem;list-style:none;margin:.45rem 0 0;padding:0}
.presets a{display:flex;align-items:center;min-height:2.75rem;height:100%;padding:.45rem .6rem;border:1px solid var(--line);border-radius:.5rem;background:var(--inset);color:var(--text);font-size:.85rem;font-weight:640;text-decoration:none}
.presets a:hover{text-decoration:underline;border-color:var(--cyan)}
.presets a[aria-current="page"]{border-color:var(--cyan);background:#17334b;color:var(--cyan);box-shadow:inset .2rem 0 var(--cyan);text-decoration:underline}
.verdict{border-left:3px solid var(--gold);padding:clamp(.8rem,2vw,1.25rem);background:linear-gradient(105deg,#1d2634,var(--panel) 65%)}
.verdict h2{font-size:clamp(1.25rem,3.2vw,2rem);margin:.35rem 0 .4rem;text-wrap:balance}
.verdict .label{color:var(--gold)}
.verdict p:not(.label){color:var(--muted);font-size:.92rem}
.verdict p+p:not(.label){margin-top:.3rem}
.comparisons{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.75rem;margin-top:.75rem}
.comparison{padding:clamp(.6rem,2vw,1.05rem);border-top:2px solid #698099}
.comparison.protected{border-top-color:var(--cyan)}
.comparison p{font-size:.87rem;color:var(--muted);margin:.6rem 0 0}
table{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.85rem}
caption{text-align:left;color:var(--text);font-size:1rem;line-height:1.3;font-weight:750;margin-bottom:.55rem}
.protected caption{color:var(--cyan)}
th,td{text-align:left;vertical-align:top;border-bottom:1px solid var(--line);padding:.45rem .35rem;overflow-wrap:anywhere}
th:first-child,td:first-child{width:21%}
thead{background:var(--inset);color:var(--muted)}
td ul{padding:0;margin:0;list-style:none}
td li+li{margin-top:.35rem}
.trace{margin-top:.75rem;padding:.8rem 1rem;color:var(--muted);font-size:.87rem;overflow-wrap:anywhere}
.trace p+p{margin-top:.3rem}
.trace strong{color:var(--text)}
@media(max-width:46rem){.comparisons{grid-template-columns:minmax(0,1fr)}.presets ul{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style></head><body>
<header class="bar"><div class="shell"><a href="/" class="wordmark">${mark} MemWard home</a></div></header>
<main class="shell replay">
<div class="replay-header">
<p class="flag">Fixed replay · Fictional data only</p>
<h1>MemWard playground</h1>
<p>Recorded offline using the MemWard gate and delete guard in temporary SQLite. This page does not run the engine, write memory, or call a model.</p>
</div>
<nav class="presets" aria-label="Fictional presets"><p class="label">Choose a preset</p><ul>${presets.map(([href, , label]) =>
    `<li><a href="${href}"${path === href ? ' aria-current="page"' : ""}>${label}</a></li>`
  ).join("")}</ul></nav>
<article aria-labelledby="verdict-title">
<div class="verdict panel">
<p class="label">MemWard verdict: ${escape(proof.decision)}</p>
<h2 id="verdict-title">${verdict}</h2>
<p>${escape(summary)}</p>
<p>${escape(unprotected.outcome)} ${proof.state_unchanged ? "Protected memory and pins stayed unchanged." : "Protected state changed."}</p>
</div>
<div class="comparisons">
<div class="comparison panel">${comparison("Unprotected simulation (last write wins, no pins)", unprotected)}</div>
<div class="comparison protected panel">${comparison("Protected by MemWard (offline run)", proof)}<p>${escape(proof.record)}</p></div>
</div>
<div class="trace panel">
<p><strong>Attempted operation:</strong> ${escape(operation)} · <strong>Source:</strong> ${escape(source_class)} · <strong>Classifier:</strong> ${escape(classifier)}</p>
<p>${escape(proof.categories.join(", "))}: ${escape(proof.reason)}</p>
<p><strong>Prior pin in verdict:</strong> ${escape(proof.pin_before ?? "Not recorded")} · <strong>Proposed slot value:</strong> ${escape(proof.proposed_value ?? "Not recorded")}</p>
</div>
</article></main>
<footer class="shell">The trusted-local playground runs the engine on each request.</footer>
</body></html>`;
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
