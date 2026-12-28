#!/usr/bin/env python3
"""Zero-dependency static site generator for sequrity.si (docs/).

Derives the searchable 50-rule catalog (docs/rules.html), 36-framework GRC
catalog (docs/frameworks.html), RFC 9116 security.txt, sitemap.xml, robots.txt,
and exact SHA-256 CSP headers (docs/vercel.json) directly from scripts/sequrity_cli.py
and sequrity.md so the website stays 100% in sync with the codebase.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
ASSETS = DOCS / "assets"

sys.path.insert(0, str(ROOT / "scripts"))
import sequrity_cli as cli  # noqa: E402

FAVICON_URI = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='8' fill='%23100c20'/%3E"
    "%3Cpath d='M16 5c.7 6.2 4.8 10.3 11 11-6.2.7-10.3 4.8-11 11-.7-6.2-4.8-10.3-11-11 "
    "6.2-.7 10.3-4.8 11-11z' fill='%23a9a5f3'/%3E%3C/svg%3E"
)

ARROW_SVG = (
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" '
    'stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h13M13 6l6 6-6 6"/></svg>'
)

STAR_SVG = (
    '<svg viewBox="0 0 24 24" fill="#fff">'
    '<path d="M12 1.5c.6 5.6 4.9 9.9 10.5 10.5-5.6.6-9.9 4.9-10.5 10.5'
    'C11.4 16.9 7.1 12.6 1.5 12 7.1 11.4 11.4 7.1 12 1.5z"/></svg>'
)


def _strip_md(text: str) -> str:
    """Convert light Markdown emphasis/code/links into clean plain text."""
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
    text = re.sub(r"\*([^*]+)\*", r"\1", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _truncate(text: str, limit: int = 230) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return cut + "…"


def _rule_category(rule_id: str) -> tuple[str, str]:
    prefix = rule_id.split("-")[1] if "-" in rule_id else "MISC"
    mapping = {
        "SEC": ("secrets", "Secrets & BaaS"),
        "BAAS": ("secrets", "Secrets & BaaS"),
        "CF": ("secrets", "Secrets & BaaS"),
        "SQL": ("injection", "Injection & Exec"),
        "PY": ("injection", "Injection & Exec"),
        "JS": ("injection", "Injection & Exec"),
        "XML": ("injection", "Injection & Exec"),
        "NEXT": ("web", "Web, Proxy & Native"),
        "EXP": ("web", "Web, Proxy & Native"),
        "PROXY": ("web", "Web, Proxy & Native"),
        "MEM": ("web", "Web, Proxy & Native"),
        "GRAPHQL": ("web", "Web, Proxy & Native"),
        "AUTH": ("auth", "Auth, OAuth & TLS"),
        "OAUTH": ("auth", "Auth, OAuth & TLS"),
        "JWT": ("auth", "Auth, OAuth & TLS"),
        "TLS": ("auth", "Auth, OAuth & TLS"),
        "CORS": ("auth", "Auth, OAuth & TLS"),
        "AI": ("ai-web3", "AI / MCP & Web3"),
        "MCP": ("ai-web3", "AI / MCP & Web3"),
        "WEB3": ("ai-web3", "AI / MCP & Web3"),
        "IAC": ("cloud", "Cloud, K8s & Docker"),
        "K8S": ("cloud", "Cloud, K8s & Docker"),
        "DOCKER": ("cloud", "Cloud, K8s & Docker"),
        "CI": ("supply", "CI & Supply Chain"),
        "SUPPLY": ("supply", "CI & Supply Chain"),
    }
    return mapping.get(prefix, ("web", "Web, Proxy & Native"))


def extract_rules() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for r in cli.SCAN_RULES:
        cat_slug, cat_label = _rule_category(r["id"])
        globs = r.get("globs", ["*"])
        globs_str = ", ".join(globs) if isinstance(globs, (list, tuple)) else str(globs)
        engine = "Regex + Python AST" if r["id"] in {"SEQ-PY-001", "SEQ-PY-002", "SEQ-PY-003", "SEQ-PY-005", "SEQ-SQL-002"} else "ReDoS-Safe Static"
        items.append({
            "id": r["id"],
            "title": r["title"],
            "severity": r["severity"],
            "cwe": r["cwe"],
            "module": r["module"],
            "controls": r.get("controls", ""),
            "globs": globs_str,
            "remediation": _strip_md(r.get("remediation", "")),
            "engine": engine,
            "cat_slug": cat_slug,
            "cat_label": cat_label,
        })
    for rid, meta in cli.STRUCTURAL_RULE_META.items():
        cat_slug, cat_label = _rule_category(rid)
        globs = meta.get("globs", "*")
        globs_str = ", ".join(globs) if isinstance(globs, (list, tuple)) else str(globs)
        items.append({
            "id": rid,
            "title": meta["title"],
            "severity": meta["severity"],
            "cwe": meta["cwe"],
            "module": meta["module"],
            "controls": meta.get("controls", ""),
            "globs": globs_str,
            "remediation": _strip_md(meta.get("remediation", "")),
            "engine": "Structural / AST",
            "cat_slug": cat_slug,
            "cat_label": cat_label,
        })
    sev_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    items.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["id"]))
    return items


def extract_frameworks() -> tuple[list[dict[str, object]], str]:
    md = (ROOT / "sequrity.md").read_text(encoding="utf-8")
    fresh_m = re.search(r"Verified As Of:\*\*\s*`(\d{4}-\d{2})`", md)
    freshness = fresh_m.group(1) if fresh_m else "2026-11"

    # Reverse-map framework ID -> CLI jurisdiction flags
    juris_by_fw: dict[str, list[str]] = {}
    for jur, fids in cli.JURISDICTION_GRC_MAP.items():
        for fid in fids:
            juris_by_fw.setdefault(fid, []).append(jur)

    part_meta = {
        "9A": ("core", "Core, Assurance & Gov-Cloud"),
        "9B": ("privacy", "Privacy, Healthcare & Regional"),
        "9C": ("sector", "AI, Finance, Product & Export"),
    }

    pattern = re.compile(r"^### (9[ABC]\.(\d+))\s+(.+)$", re.M)
    matches = list(pattern.finditer(md))
    frameworks: list[dict[str, object]] = []

    for idx, m in enumerate(matches):
        fid = m.group(1)
        num = int(m.group(2))
        title = m.group(3).strip()
        if num == 0 or fid == "9C.12":
            continue
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md)
        body = md[start:end]

        applies_m = re.search(r"\*\*Applies When:\*\*\s*(.+)", body)
        applies = _truncate(_strip_md(applies_m.group(1))) if applies_m else ""
        deltas_m = re.search(r"\*\*Inherits & Deltas:\*\*\s*(.+)", body)
        deltas = _truncate(_strip_md(deltas_m.group(1)), 190) if deltas_m else ""

        part_key = fid.split(".")[0]
        part_slug, part_label = part_meta[part_key]
        juris = sorted(juris_by_fw.get(fid, []))

        frameworks.append({
            "id": fid,
            "title": title,
            "part_slug": part_slug,
            "part_label": part_label,
            "applies": applies,
            "deltas": deltas,
            "jurisdictions": juris,
            "freshness": freshness,
        })

    return frameworks, freshness


def extract_shared_font() -> None:
    """Extract embedded Inter woff2 font from docs/index.html to docs/assets/inter.woff2."""
    font_path = ASSETS / "inter.woff2"
    index_path = DOCS / "index.html"
    index_text = index_path.read_text(encoding="utf-8")
    m = re.search(r"url\(data:font/woff2;base64,([A-Za-z0-9+/=]+)\)", index_text)
    if m:
        ASSETS.mkdir(parents=True, exist_ok=True)
        font_path.write_bytes(base64.b64decode(m.group(1)))
        new_font_face = (
            "@font-face{font-family:'Inter';font-style:normal;font-weight:400 600;"
            "font-display:swap;src:url('assets/inter.woff2') format('woff2');}"
        )
        index_text = re.sub(
            r"@font-face\{font-family:'Inter';[^}]+\}",
            new_font_face,
            index_text,
            count=1,
        )
        if 'href="assets/inter.woff2"' not in index_text:
            preload = '<link rel="preload" href="assets/inter.woff2" as="font" type="font/woff2" crossorigin>\n'
            index_text = index_text.replace("<style>\n", preload + "<style>\n", 1)
        index_path.write_text(index_text, encoding="utf-8")
    elif not font_path.is_file():
        raise RuntimeError("inter.woff2 missing and no inline woff2 found in docs/index.html")


SHARED_CSS = """
@font-face{font-family:'Inter';font-style:normal;font-weight:400 600;font-display:swap;src:url('assets/inter.woff2') format('woff2');}
:root{
  --page:#fcfcfc; --frame:#100c20; --surface:#16112b; --deep:#0a0716; --ink:#141123;
  --lilac:#a9a5f3; --butter:#f8ec9e; --coral:#f69b8d; --soft:#b7b5c6; --line:rgba(196,193,255,.32);
}
*{box-sizing:border-box;margin:0;padding:0}
html{background:var(--page);-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;scroll-behavior:smooth}
body{font-family:'Inter',system-ui,sans-serif;color:#fff;background:var(--page);padding:12px 15px 15px;overflow-x:hidden}
a{color:inherit;text-decoration:none}
button{font:inherit;color:inherit;background:none;border:0;cursor:pointer}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--butter);outline-offset:3px}
svg{display:block}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.wrap{max-width:1410px;margin:0 auto;display:grid;gap:14px}
.panel{background:var(--frame);border-radius:28px;padding:28px 48px 40px;position:relative;overflow:hidden}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap;padding-bottom:24px;border-bottom:1px solid rgba(255,255,255,.16)}
.logo{display:inline-flex;align-items:center;gap:12px;color:#fff;font-size:21px;font-weight:500;letter-spacing:.01em}
.logo-mark{width:34px;height:34px;border:1.5px solid #fff;border-radius:9px;display:grid;place-items:center}
.logo-mark svg{width:64%;height:64%}
.nav{display:flex;align-items:center;gap:6px;flex-wrap:wrap;border:1px solid rgba(255,255,255,.26);border-radius:999px;padding:4px 8px}
.nav a{padding:7px 14px;border-radius:999px;font-size:14.5px;color:#d8d6e8;transition:background .2s,color .2s}
.nav a:hover{color:#fff}
.nav a[aria-current="page"]{background:var(--lilac);color:var(--ink);font-weight:500}
.top-cta{display:inline-flex;align-items:center;gap:10px;height:40px;padding:0 18px 0 12px;border:1.5px solid #fff;border-radius:999px;font-size:14.5px;transition:background .2s,color .2s}
.top-cta:hover{background:#fff;color:var(--ink)}
.arrow{width:22px;height:22px;border-radius:50%;background:#fff;color:var(--ink);display:grid;place-items:center;flex:none}
.top-cta:hover .arrow{background:var(--ink);color:#fff}
.arrow svg{width:54%;height:54%}

.hero-sub{padding-top:34px;display:flex;align-items:flex-end;justify-content:space-between;gap:28px;flex-wrap:wrap}
.hero-sub h1{font-size:clamp(34px,4.8vw,64px);font-weight:400;line-height:1.06;letter-spacing:-.04em}
.hero-sub p{margin-top:16px;max-width:680px;font-size:18px;line-height:1.5;color:var(--soft)}
.kpi-strip{display:flex;gap:12px;flex-wrap:wrap}
.kpi{padding:12px 18px;border-radius:16px;border:1px solid var(--line);background:rgba(255,255,255,.025);min-width:118px}
.kpi strong{display:block;font-size:24px;font-weight:500;letter-spacing:-.03em;color:#fff}
.kpi.butter strong{color:var(--butter)}
.kpi.lilac strong{color:var(--lilac)}
.kpi span{display:block;margin-top:2px;font-size:12.5px;color:var(--soft)}

.controls{margin-top:28px;display:grid;gap:14px}
.search-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.search-input{flex:1;min-width:240px;height:46px;padding:0 18px;border-radius:999px;border:1px solid rgba(196,193,255,.45);background:var(--deep);color:#fff;font:inherit;font-size:15px}
.search-input::placeholder{color:#8a879e}
.count-pill{font-size:14px;color:var(--soft);white-space:nowrap}
.count-pill strong{color:var(--butter);font-weight:500}
.pill-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.filter-btn{height:36px;padding:0 15px;border-radius:999px;font-size:13.5px;border:1px solid rgba(255,255,255,.28);color:#d7d5e6;transition:background .2s,color .2s,border-color .2s}
.filter-btn:hover{border-color:rgba(255,255,255,.72)}
.filter-btn[aria-pressed="true"]{background:var(--lilac);border-color:var(--lilac);color:var(--ink);font-weight:500}
.filter-btn.sev[aria-pressed="true"]{background:var(--butter);border-color:var(--butter);color:var(--ink)}

.grid{margin-top:24px;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
.item{border:1px solid var(--line);border-radius:20px;padding:22px 24px;background:rgba(255,255,255,.02);display:flex;flex-direction:column;gap:12px;transition:border-color .25s,background .25s}
.item:hover{border-color:rgba(248,236,158,.65);background:rgba(248,236,158,.035)}
.item[hidden]{display:none}
.item-top{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.item-id{font-family:ui-monospace,'SFMono-Regular',Menlo,Monaco,Consolas,monospace;font-size:14px;font-weight:500;color:var(--lilac);letter-spacing:.01em}
.badges{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.badge{padding:3px 10px;border-radius:999px;font-size:12px;font-weight:500;border:1px solid rgba(255,255,255,.22);color:#e2e0f0}
.badge.p0{background:rgba(246,155,141,.16);border-color:rgba(246,155,141,.55);color:var(--coral)}
.badge.p1{background:rgba(248,236,158,.15);border-color:rgba(248,236,158,.55);color:var(--butter)}
.badge.p2{background:rgba(169,165,243,.14);border-color:rgba(169,165,243,.45);color:var(--lilac)}
.badge.jur{background:rgba(169,165,243,.14);border-color:rgba(169,165,243,.45);color:var(--lilac)}
.item h2{font-size:19px;font-weight:500;line-height:1.3;letter-spacing:-.02em;color:#fff}
.item-desc{font-size:14.5px;line-height:1.55;color:var(--soft)}
.item-meta{font-size:13px;line-height:1.5;color:#9d9ab3;display:flex;gap:12px;flex-wrap:wrap}
.item-meta strong{color:#d7d5e6;font-weight:500}
.cmd-row{margin-top:auto;display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:12px;background:var(--deep);border:1px solid rgba(255,255,255,.1)}
.cmd-row code{flex:1;min-width:0;overflow-x:auto;white-space:nowrap;font-family:ui-monospace,'SFMono-Regular',Menlo,Monaco,Consolas,monospace;font-size:12.5px;color:#dad8f0}
.copy-btn{flex:none;height:28px;padding:0 12px;border-radius:999px;font-size:12px;font-weight:500;background:rgba(248,236,158,.15);color:var(--butter);border:1px solid rgba(248,236,158,.45);transition:background .2s,color .2s}
.copy-btn:hover{background:var(--butter);color:var(--ink)}

.empty{margin-top:24px;padding:32px;text-align:center;border:1px dashed var(--line);border-radius:18px;color:var(--soft);font-size:15px}
.empty[hidden]{display:none}

.cta-banner{display:flex;align-items:center;justify-content:space-between;gap:24px;flex-wrap:wrap;padding:28px 34px;border-radius:24px;border:1px solid rgba(248,236,158,.55);background:linear-gradient(180deg,rgba(248,236,158,.08),rgba(169,165,243,.04))}
.cta-banner h2{font-size:26px;font-weight:500;letter-spacing:-.03em}
.cta-banner p{margin-top:6px;font-size:15.5px;color:var(--soft);max-width:680px;line-height:1.5}
.cta-actions{display:flex;gap:12px;flex-wrap:wrap}
.btn-butter{height:42px;padding:0 20px;border-radius:999px;font-size:14.5px;font-weight:500;background:var(--butter);color:var(--ink);display:inline-flex;align-items:center;transition:opacity .2s}
.btn-butter:hover{opacity:.9}
.btn-ghost{height:42px;padding:0 18px;border-radius:999px;font-size:14.5px;border:1px solid rgba(255,255,255,.35);color:#eceaf4;display:inline-flex;align-items:center;transition:border-color .2s}
.btn-ghost:hover{border-color:#fff}

.foot{padding-top:22px;border-top:1px solid rgba(255,255,255,.16);display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;font-size:14px;color:var(--soft)}
.foot-links{display:flex;gap:18px;flex-wrap:wrap}
.foot-links a{color:#eceaf4;transition:color .2s}
.foot-links a:hover{color:var(--butter)}

@media (max-width:860px){
  body{padding:8px}
  .panel{padding:20px 18px 28px;border-radius:22px}
  .grid{grid-template-columns:1fr}
  .cta-banner{padding:22px 18px}
}
"""


def _filter_script(page_kind: str) -> str:
    return (
        "(function(){\n"
        "  var search=document.getElementById('q');\n"
        "  var items=[].slice.call(document.querySelectorAll('.item'));\n"
        "  var countEl=document.getElementById('visible-count');\n"
        "  var emptyEl=document.getElementById('empty-state');\n"
        "  var state={a:'all',b:'all',q:''};\n"
        "  function apply(){\n"
        "    var shown=0;\n"
        "    items.forEach(function(el){\n"
        "      var okA=state.a==='all'||el.dataset.fa===state.a;\n"
        "      var okB=state.b==='all'||el.dataset.fb===state.b;\n"
        "      var okQ=!state.q||el.dataset.search.indexOf(state.q)!==-1;\n"
        "      var vis=okA&&okB&&okQ;\n"
        "      el.hidden=!vis;\n"
        "      if(vis)shown++;\n"
        "    });\n"
        "    if(countEl)countEl.textContent=String(shown);\n"
        "    if(emptyEl)emptyEl.hidden=shown>0;\n"
        "  }\n"
        "  document.querySelectorAll('[data-filter-a]').forEach(function(btn){\n"
        "    btn.addEventListener('click',function(){\n"
        "      state.a=btn.dataset.filterA;\n"
        "      document.querySelectorAll('[data-filter-a]').forEach(function(b){b.setAttribute('aria-pressed',b===btn?'true':'false')});\n"
        "      apply();\n"
        "    });\n"
        "  });\n"
        "  document.querySelectorAll('[data-filter-b]').forEach(function(btn){\n"
        "    btn.addEventListener('click',function(){\n"
        "      state.b=btn.dataset.filterB;\n"
        "      document.querySelectorAll('[data-filter-b]').forEach(function(b){b.setAttribute('aria-pressed',b===btn?'true':'false')});\n"
        "      apply();\n"
        "    });\n"
        "  });\n"
        "  if(search){search.addEventListener('input',function(){state.q=(search.value||'').trim().toLowerCase();apply()})}\n"
        "  document.querySelectorAll('.copy-btn').forEach(function(btn){\n"
        "    btn.addEventListener('click',function(){\n"
        "      var code=btn.parentElement&&btn.parentElement.querySelector('code');\n"
        "      var txt=code?code.textContent:'';\n"
        "      function done(){btn.textContent='Copied';setTimeout(function(){btn.textContent='Copy'},1600)}\n"
        "      if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(done,function(){btn.textContent='Copy'})}\n"
        "      else{var ta=document.createElement('textarea');ta.value=txt;ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');done()}catch(e){}document.body.removeChild(ta)}\n"
        "    });\n"
        "  });\n"
        f"  /* page:{page_kind} */\n"
        "})();\n"
    )


def _shell_nav(current: str) -> str:
    def link(href: str, label: str, key: str, ext: bool = False) -> str:
        cur = ' aria-current="page"' if current == key else ""
        extra = ' target="_blank" rel="noopener noreferrer"' if ext else ""
        return f'<a href="{href}"{cur}{extra}>{label}</a>'

    return (
        '<header class="topbar">'
        f'<a class="logo" href="index.html" aria-label="Sequrity home"><span class="logo-mark">{STAR_SVG}</span>SEQURITY</a>'
        '<nav class="nav" aria-label="Catalog navigation">'
        + link("index.html", "Overview", "home")
        + link("rules.html", "50 Rules", "rules")
        + link("frameworks.html", "36 Frameworks", "frameworks")
        + link("demo-report.html", "Sample Report", "demo", ext=True)
        + link("https://github.com/smolboon/sequrity", "GitHub", "github", ext=True)
        + "</nav>"
        f'<a class="top-cta" href="index.html#engage"><span class="arrow">{ARROW_SVG}</span>For Teams</a>'
        "</header>"
    )


def build_rules_page(rules: list[dict[str, str]]) -> str:
    p0 = sum(1 for r in rules if r["severity"] == "P0")
    p1 = sum(1 for r in rules if r["severity"] == "P1")
    p2 = sum(1 for r in rules if r["severity"] == "P2")

    cat_order = [
        ("secrets", "Secrets & BaaS"),
        ("injection", "Injection & Exec"),
        ("auth", "Auth, OAuth & TLS"),
        ("ai-web3", "AI / MCP & Web3"),
        ("cloud", "Cloud, K8s & Docker"),
        ("supply", "CI & Supply Chain"),
        ("web", "Web, Proxy & Native"),
    ]
    cat_counts = {slug: sum(1 for r in rules if r["cat_slug"] == slug) for slug, _ in cat_order}

    cat_buttons = ['<button class="filter-btn" type="button" data-filter-b="all" aria-pressed="true">All Categories</button>']
    for slug, label in cat_order:
        if cat_counts[slug]:
            cat_buttons.append(
                f'<button class="filter-btn" type="button" data-filter-b="{slug}" aria-pressed="false">'
                f'{html.escape(label)} ({cat_counts[slug]})</button>'
            )

    cards_html: list[str] = []
    for r in rules:
        sev_cls = r["severity"].lower()
        search_blob = " ".join([
            r["id"], r["title"], r["severity"], r["cwe"], f"§{r['module']}",
            r["controls"], r["globs"], r["remediation"], r["cat_label"], r["engine"],
        ]).lower()
        cmd = f"sequrity explain {r['id']} --with-module"
        controls_html = (
            f'<span><strong>Controls:</strong> {html.escape(r["controls"])}</span>'
            if r["controls"]
            else ""
        )
        cards_html.append(
            f'<article class="item" data-fa="{html.escape(r["severity"])}" '
            f'data-fb="{html.escape(r["cat_slug"])}" data-search="{html.escape(search_blob)}">'
            '<div class="item-top">'
            f'<span class="item-id">{html.escape(r["id"])}</span>'
            '<div class="badges">'
            f'<span class="badge {sev_cls}">{html.escape(r["severity"])}</span>'
            f'<span class="badge">{html.escape(r["cwe"])}</span>'
            f'<span class="badge">§{html.escape(r["module"])}</span>'
            f'<span class="badge">{html.escape(r["engine"])}</span>'
            '</div></div>'
            f'<h2>{html.escape(r["title"])}</h2>'
            f'<p class="item-desc">{html.escape(r["remediation"])}</p>'
            f'<div class="item-meta"><span><strong>Scope:</strong> {html.escape(r["globs"])}</span>{controls_html}</div>'
            f'<div class="cmd-row"><code>{html.escape(cmd)}</code>'
            '<button class="copy-btn" type="button" aria-live="polite">Copy</button></div>'
            '</article>'
        )

    script_body = _filter_script("rules")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sequrity — 50 Static &amp; Python AST Security Rules</title>
<meta name="description" content="Explore all 50 ReDoS-safe static and Python AST security rules in Sequrity: P0/P1/P2 severities, CWE IDs, GRC control mappings, and remediation commands.">
<link rel="canonical" href="https://sequrity.si/rules">
<meta property="og:type" content="website">
<meta property="og:url" content="https://sequrity.si/rules">
<meta property="og:title" content="Sequrity — 50 Static &amp; Python AST Security Rules">
<meta property="og:description" content="Zero-dependency, ReDoS-safe static + Python AST rules covering secrets, SQLi, XSS, OAuth, FastMCP, Solidity, K8s, Terraform, and CI supply chain.">
<meta property="og:image" content="https://sequrity.si/assets/og-card.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="{FAVICON_URI}">
<link rel="preload" href="assets/inter.woff2" as="font" type="font/woff2" crossorigin>
<style>{SHARED_CSS}</style>
</head>
<body>
<div class="wrap">
  <section class="panel">
    {_shell_nav("rules")}
    <div class="hero-sub">
      <div>
        <h1>50 Deterministic Rules</h1>
        <p>Zero-dependency ReDoS-safe static patterns paired with a multi-line Python AST analyzer. Every rule maps to a CWE, a Sequrity playbook module (§X.Y), and GRC control clauses—verified at 100% precision / 0 FP across our 76-case and 500-file polyglot benchmark.</p>
      </div>
      <div class="kpi-strip">
        <div class="kpi butter"><strong>{len(rules)}</strong><span>Total rules</span></div>
        <div class="kpi"><strong>{p0}</strong><span>P0 critical</span></div>
        <div class="kpi lilac"><strong>{p1}</strong><span>P1 high</span></div>
        <div class="kpi"><strong>{p2}</strong><span>P2 medium</span></div>
      </div>
    </div>

    <div class="controls">
      <div class="search-row">
        <label for="q" class="sr-only">Filter security rules</label>
        <input class="search-input" id="q" type="search" placeholder="Search by rule ID, CWE, stack, or control (e.g. SEQ-MCP-001, CWE-89, Terraform, SOC2)…" autocomplete="off">
        <span class="count-pill">Showing <strong id="visible-count">{len(rules)}</strong> of {len(rules)} rules</span>
      </div>
      <div class="pill-row" role="group" aria-label="Filter by severity">
        <button class="filter-btn sev" type="button" data-filter-a="all" aria-pressed="true">All Severities</button>
        <button class="filter-btn sev" type="button" data-filter-a="P0" aria-pressed="false">P0 Critical ({p0})</button>
        <button class="filter-btn sev" type="button" data-filter-a="P1" aria-pressed="false">P1 High ({p1})</button>
        <button class="filter-btn sev" type="button" data-filter-a="P2" aria-pressed="false">P2 Medium ({p2})</button>
      </div>
      <div class="pill-row" role="group" aria-label="Filter by category">
        {"".join(cat_buttons)}
      </div>
    </div>

    <div class="grid" id="rules-grid">
      {"".join(cards_html)}
    </div>
    <div class="empty" id="empty-state" hidden>No rules match your filter. Clear the search box or switch severity/category pills.</div>
  </section>

  <section class="panel">
    <div class="cta-banner">
      <div>
        <h2>Need custom rules for your internal stack?</h2>
        <p>Run all 50 rules free today with <code style="color:#fff">sequrity scan .</code>—or book a fixed-scope Hardening Sprint to roll out legacy baselines, tamper-resistant PR gates, and custom org invariants with zero lock-in.</p>
      </div>
      <div class="cta-actions">
        <a class="btn-butter" href="index.html#engage">Book a Hardening Sprint</a>
        <a class="btn-ghost" href="frameworks.html">Explore 36 Frameworks</a>
      </div>
    </div>
    <footer class="foot" style="margin-top:24px">
      <span>Generated directly from <strong>scripts/sequrity_cli.py</strong> (v{html.escape(cli.CLI_VERSION)}) · MIT License</span>
      <div class="foot-links">
        <a href="index.html">Home</a>
        <a href="frameworks.html">36 Frameworks</a>
        <a href="demo-report.html" target="_blank" rel="noopener noreferrer">Sample Report</a>
        <a href="https://github.com/smolboon/sequrity" target="_blank" rel="noopener noreferrer">GitHub</a>
        <a href="mailto:hello@sequrity.si">Contact</a>
      </div>
    </footer>
  </section>
</div>
<script>{script_body}</script>
</body>
</html>
"""


def build_frameworks_page(frameworks: list[dict[str, object]], freshness: str) -> str:
    core_n = sum(1 for f in frameworks if f["part_slug"] == "core")
    priv_n = sum(1 for f in frameworks if f["part_slug"] == "privacy")
    sec_n = sum(1 for f in frameworks if f["part_slug"] == "sector")

    cards_html: list[str] = []
    for f in frameworks:
        fid = str(f["id"])
        title = str(f["title"])
        part_slug = str(f["part_slug"])
        part_label = str(f["part_label"])
        applies = str(f["applies"])
        deltas = str(f["deltas"])
        juris = list(f["jurisdictions"])  # type: ignore[arg-type]
        jur_badges = "".join(f'<span class="badge jur">--jurisdictions {html.escape(j)}</span>' for j in juris)
        if juris:
            cmd = f"sequrity bundle . --jurisdictions {juris[0]} --include-scan"
        else:
            cmd = f"sequrity bundle . --frameworks {fid} --include-scan"
        search_blob = " ".join([fid, title, part_label, applies, deltas, " ".join(juris)]).lower()
        deltas_html = f'<div class="item-meta"><span><strong>Focus:</strong> {html.escape(deltas)}</span></div>' if deltas else ""

        cards_html.append(
            f'<article class="item" data-fa="{html.escape(part_slug)}" data-fb="all" data-search="{html.escape(search_blob)}">'
            '<div class="item-top">'
            f'<span class="item-id">§{html.escape(fid)}</span>'
            '<div class="badges">'
            f'<span class="badge">{html.escape(part_label)}</span>'
            f'{jur_badges}'
            '</div></div>'
            f'<h2>{html.escape(title)}</h2>'
            f'<p class="item-desc">{html.escape(applies)}</p>'
            f'{deltas_html}'
            f'<div class="cmd-row"><code>{html.escape(cmd)}</code>'
            '<button class="copy-btn" type="button" aria-live="polite">Copy</button></div>'
            '</article>'
        )

    script_body = _filter_script("frameworks")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sequrity — All 36 Global GRC &amp; Compliance Frameworks</title>
<meta name="description" content="Fix once, satisfy 36 global compliance frameworks: SOC 2, ISO 27001, GDPR, HIPAA, PCI DSS, EU AI Act, EU CRA, NIS2, DORA, FedRAMP, CMMC, DPDPA, and more.">
<link rel="canonical" href="https://sequrity.si/frameworks">
<meta property="og:type" content="website">
<meta property="og:url" content="https://sequrity.si/frameworks">
<meta property="og:title" content="Sequrity — All 36 Global GRC &amp; Compliance Frameworks">
<meta property="og:description" content="Map every closed security PR directly to reusable audit evidence across 36 global security, privacy, AI, and financial frameworks.">
<meta property="og:image" content="https://sequrity.si/assets/og-card.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="{FAVICON_URI}">
<link rel="preload" href="assets/inter.woff2" as="font" type="font/woff2" crossorigin>
<style>{SHARED_CSS}</style>
</head>
<body>
<div class="wrap">
  <section class="panel">
    {_shell_nav("frameworks")}
    <div class="hero-sub">
      <div>
        <h1>36 Global Frameworks</h1>
        <p>Fix once, satisfy many. Sequrity’s Two-Stage Compliance Router loads only the exact frameworks triggered by your org tier, jurisdictions, and tech stack—and Part 10 cross-walks closed engineering fixes directly into reusable CI audit evidence.</p>
      </div>
      <div class="kpi-strip">
        <div class="kpi butter"><strong>{len(frameworks)}</strong><span>GRC frameworks</span></div>
        <div class="kpi"><strong>{core_n}</strong><span>Core &amp; Gov</span></div>
        <div class="kpi lilac"><strong>{priv_n}</strong><span>Privacy &amp; Health</span></div>
        <div class="kpi"><strong>{sec_n}</strong><span>AI, Fin &amp; CRA</span></div>
      </div>
    </div>

    <div class="controls">
      <div class="search-row">
        <label for="q" class="sr-only">Filter compliance frameworks</label>
        <input class="search-input" id="q" type="search" placeholder="Search by framework, region, or regulation (e.g. EU AI Act, SOC 2, GDPR, HIPAA, FedRAMP, CRA, DORA)…" autocomplete="off">
        <span class="count-pill">Showing <strong id="visible-count">{len(frameworks)}</strong> of {len(frameworks)} frameworks · Verified As Of <strong>{html.escape(freshness)}</strong></span>
      </div>
      <div class="pill-row" role="group" aria-label="Filter by domain">
        <button class="filter-btn sev" type="button" data-filter-a="all" aria-pressed="true">All Frameworks ({len(frameworks)})</button>
        <button class="filter-btn" type="button" data-filter-a="core" aria-pressed="false">Core, Assurance &amp; Gov-Cloud ({core_n})</button>
        <button class="filter-btn" type="button" data-filter-a="privacy" aria-pressed="false">Privacy, Healthcare &amp; Regional ({priv_n})</button>
        <button class="filter-btn" type="button" data-filter-a="sector" aria-pressed="false">AI, Finance, Product &amp; Export ({sec_n})</button>
      </div>
    </div>

    <div class="grid" id="frameworks-grid">
      {"".join(cards_html)}
    </div>
    <div class="empty" id="empty-state" hidden>No frameworks match your query. Try searching by region (EU, US, UK, IN, BR) or standard name.</div>
  </section>

  <section class="panel">
    <div class="cta-banner">
      <div>
        <h2>Preparing for SOC 2, ISO 27001, GDPR, or EU AI Act?</h2>
        <p>Start free with the MIT CLI today, or bring us in for a fixed-scope Audit-Readiness &amp; Hardening Sprint—mapping your live repo fixes, CI gates, and regression tests directly to auditor-ready evidence.</p>
      </div>
      <div class="cta-actions">
        <a class="btn-butter" href="index.html#engage">Book an Audit-Readiness Sprint</a>
        <a class="btn-ghost" href="rules.html">Inspect 50 Scan Rules</a>
      </div>
    </div>
    <footer class="foot" style="margin-top:24px">
      <span>Generated directly from <strong>sequrity.md</strong> Parts 9A–9C (Verified As Of {html.escape(freshness)}) · Engineering reference, not legal counsel.</span>
      <div class="foot-links">
        <a href="index.html">Home</a>
        <a href="rules.html">50 Rules</a>
        <a href="demo-report.html" target="_blank" rel="noopener noreferrer">Sample Report</a>
        <a href="https://github.com/smolboon/sequrity" target="_blank" rel="noopener noreferrer">GitHub</a>
        <a href="mailto:hello@sequrity.si">Contact</a>
      </div>
    </footer>
  </section>
</div>
<script>{script_body}</script>
</body>
</html>
"""


def _csp_for_html(html_text: str, *, allow_media: bool = False) -> str:
    scripts = re.findall(r"<script(?:\s+[^>]*)?>(.*?)</script>", html_text, re.S)
    hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
        for body in scripts
    ]
    script_src = " ".join(hashes) if hashes else "'none'"
    media_part = "media-src 'self'; " if allow_media else "media-src 'none'; "
    return (
        "default-src 'self'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        + media_part
        + "font-src 'self'; "
        "connect-src 'none'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )


def write_supporting_files() -> None:
    # RFC 9116 security.txt
    wk = DOCS / ".well-known"
    wk.mkdir(parents=True, exist_ok=True)
    (wk / "security.txt").write_text(
        "Contact: mailto:hello@sequrity.si\n"
        "Expires: 2027-12-28T00:00:00.000Z\n"
        "Preferred-Languages: en\n"
        "Canonical: https://sequrity.si/.well-known/security.txt\n"
        "Policy: https://github.com/smolboon/sequrity/blob/main/README.md\n",
        encoding="utf-8",
    )

    # robots.txt
    (DOCS / "robots.txt").write_text(
        "User-agent: *\n"
        "Allow: /\n\n"
        "Sitemap: https://sequrity.si/sitemap.xml\n",
        encoding="utf-8",
    )

    # sitemap.xml
    urls = [
        ("https://sequrity.si/", "1.0"),
        ("https://sequrity.si/rules", "0.9"),
        ("https://sequrity.si/frameworks", "0.9"),
        ("https://sequrity.si/demo-report", "0.7"),
    ]
    entries = "\n".join(
        f"  <url><loc>{u}</loc><priority>{prio}</priority></url>" for u, prio in urls
    )
    (DOCS / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>\n",
        encoding="utf-8",
    )


def write_vercel_config() -> None:
    index_csp = _csp_for_html((DOCS / "index.html").read_text(encoding="utf-8"), allow_media=True)
    rules_csp = _csp_for_html((DOCS / "rules.html").read_text(encoding="utf-8"), allow_media=False)
    fw_csp = _csp_for_html((DOCS / "frameworks.html").read_text(encoding="utf-8"), allow_media=False)

    cfg = {
        "cleanUrls": True,
        "headers": [
            {
                "source": "/(.*)",
                "headers": [
                    {"key": "X-Content-Type-Options", "value": "nosniff"},
                    {"key": "X-Frame-Options", "value": "DENY"},
                    {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
                    {"key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=(), payment=()"},
                ],
            },
            {
                "source": "/(|index\\.html)",
                "headers": [{"key": "Content-Security-Policy", "value": index_csp}],
            },
            {
                "source": "/rules(\\.html)?",
                "headers": [{"key": "Content-Security-Policy", "value": rules_csp}],
            },
            {
                "source": "/frameworks(\\.html)?",
                "headers": [{"key": "Content-Security-Policy", "value": fw_csp}],
            },
            {
                "source": "/assets/(.*)",
                "headers": [{"key": "Cache-Control", "value": "public, max-age=31536000, immutable"}],
            },
        ],
    }
    (DOCS / "vercel.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    extract_shared_font()
    rules = extract_rules()
    frameworks, freshness = extract_frameworks()
    assert len(rules) == 50, f"Expected 50 rules, got {len(rules)}"
    assert len(frameworks) == 36, f"Expected 36 frameworks, got {len(frameworks)}"

    (DOCS / "rules.html").write_text(build_rules_page(rules), encoding="utf-8")
    (DOCS / "frameworks.html").write_text(build_frameworks_page(frameworks, freshness), encoding="utf-8")
    write_supporting_files()
    write_vercel_config()

    print(
        f"[build_site] built docs/rules.html ({len(rules)} rules), "
        f"docs/frameworks.html ({len(frameworks)} frameworks, Verified As Of {freshness}), "
        "docs/assets/inter.woff2, .well-known/security.txt, sitemap.xml, robots.txt, and docs/vercel.json"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
