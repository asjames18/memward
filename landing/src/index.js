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

export default {
  fetch() {
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
  },
};
