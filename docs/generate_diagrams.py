#!/usr/bin/env python3
"""Generate static SVG images of the CVE pipeline flow and the warehouse star-schema ERD.

Self-contained, light-theme SVGs (own background rect so they read on GitHub dark mode too),
mirroring the approved HTML artifact's layout, palette and geometry.
"""
import os

# Emit alongside this script (the repo's docs/ directory).
OUT = os.path.dirname(os.path.abspath(__file__))

# ---- palette (light) -------------------------------------------------------
INK, INK2, INK3 = "#1a2230", "#55627a", "#8592a6"
BG, PANEL, SURF = "#ffffff", "#f4f6fa", "#ffffff"
BORDER, BORDERS = "#d7dee9", "#c3cddb"
ACCENT = "#3a6ea8"
BRONZE, BRONZE_S = "#a86a34", "#f4e7d8"
SILVER, SILVER_S = "#6f7d90", "#e7ebf1"
GOLD, GOLD_S = "#b58a26", "#f5ecd4"
FACT, FACT_S = "#b0413f", "#f7e5e4"
DIM, DIM_S = "#2b856f", "#e0f0eb"
BRIDGE, BRIDGE_S = "#55658a", "#e6e9f2"
ELINE, ELABEL = "#aab4c5", "#6a7688"
MONO = "ui-monospace, 'SF Mono', 'Cascadia Code', Consolas, monospace"
SANS = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def rtop(x, y, w, h, r):
    """Path for a rectangle rounded only on the top two corners."""
    return (f"M{x} {y+h} L{x} {y+r} Q{x} {y} {x+r} {y} "
            f"L{x+w-r} {y} Q{x+w} {y} {x+w} {y+r} L{x+w} {y+h} Z")


# =====================================================================================
# 1) PIPELINE FLOW
# =====================================================================================
def icon(paths, x, y, size, color, sw=1.6, src=32):
    s = size / src
    body = "".join(f'<path d="{d}"/>' if not d.startswith("C:") else
                   f'<circle cx="{d[2:].split()[0]}" cy="{d[2:].split()[1]}" r="{d[2:].split()[2]}"/>'
                   for d in paths)
    return (f'<g transform="translate({x},{y}) scale({s:.4f})" fill="none" stroke="{color}" '
            f'stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round">{body}</g>')


IC_SRC = {
    "nvd": ["M9.5 20a5 5 0 0 1 .8-9.94A6.5 6.5 0 0 1 22.7 11 4.8 4.8 0 0 1 22 20.5",
            "M16 14.5v9m0 0 3.4-3.4M16 23.5l-3.4-3.4"],
    "bronze": ["M11 11h15v18h-15z", "M6 6h15v18h-15z", "M9.5 11h8M9.5 14.5h8M9.5 18h5"],
    "silver": ["M5 8h22", "M5.5 8.5 14 18v8.5l4-2V18l8.5-9.5"],
    "gold": ["C:16 16 3.3", "C:16 5.5 2.1", "C:26 11 2.1", "C:24 25 2.1", "C:8 25 2.1", "C:6 11 2.1",
             "M16 12.7V7.6M18.7 14.3l5.5-2.6M18.2 18.6l4.6 4.2M13.8 18.6 9.4 22.8M13.3 14.3 7.8 11.7"],
    "cons": ["M6 26h20", "M8.5 16h4v10h-4z", "M14 10h4v16h-4z", "M19.5 19h4v7h-4z"],
}
FEED_IC = {
    "kev": ["M10 2.3 16 4.5v4.6c0 3.9-2.6 6.6-6 7.6-3.4-1-6-3.7-6-7.6V4.5z", "M10 6.6v3.4", "M10 12.9h.01"],
    "epss": ["M3.5 14.5a7 7 0 1 1 13 0", "M10 14.5 13 10"],
    "cwe": ["M6.5 7h7v8h-7z", "M10 4.6V7M4.6 8.2 6.6 9.4M15.4 8.2 13.4 9.4M4.2 12.5H6M14 12.5h1.8M5.2 15.6l1.7-1.2M14.8 15.6l-1.7-1.2"],
    "cpe": ["M10.4 3.5H5.2a1.7 1.7 0 0 0-1.7 1.7v5.2c0 .45.18.88.5 1.2l5 5a1.7 1.7 0 0 0 2.4 0l4.8-4.8a1.7 1.7 0 0 0 0-2.4l-5-5a1.7 1.7 0 0 0-1.2-.5z", "C:7.3 7.3 1.1"],
}


def txt(x, y, s, size, color, family=SANS, weight="400", anchor="start", spacing=None, upper=False):
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" '
            f'fill="{color}" font-weight="{weight}" text-anchor="{anchor}"{ls}>{esc(s)}</text>')


def pill(x, y, w, h, fill, stroke, text, tcolor, tsize=10, family=MONO, weight="600"):
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h/2}" fill="{fill}"'
    out += f' stroke="{stroke}"/>' if stroke else "/>"
    out += txt(x + w / 2, y + h / 2 + tsize * 0.35, text, tsize, tcolor, family, weight, "middle",
               spacing="0.06em")
    return out


def chip(x, y, text, color):
    w = len(text) * 6.0 + 14
    h = 16
    return w + 5, (f'<rect x="{x}" y="{y}" width="{w:.0f}" height="{h}" rx="8" fill="#ffffff" '
                   f'stroke="{color}" stroke-opacity="0.5"/>'
                   + txt(x + w / 2, y + h / 2 + 3.4, text, 10, color, MONO, "600", "middle"))


def arrow(x1, x2, y, color, label):
    mid = (x1 + x2) / 2
    head = (f'<path d="M{x2-7} {y-4} L{x2} {y} L{x2-7} {y+4}" fill="none" stroke="{color}" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>')
    line = f'<line x1="{x1}" y1="{y}" x2="{x2-3}" y2="{y}" stroke="{color}" stroke-width="1.8"/>'
    lw = len(label) * 6.6 + 16
    lbl = pill(mid - lw / 2, y + 12, lw, 17, "#ffffff", color, label.upper(), color, 9.5)
    return line + head + lbl


def pipeline_svg():
    W = 1180
    ym, bh = 26, 172
    boxes = {
        "src": (20, 150), "bronze": (216, 210), "silver": (472, 210),
        "gold": (728, 210), "cons": (984, 150),
    }
    s = []
    # tiers
    def endpoint(x, w, ic, kicker, title, d1, d2):
        o = f'<rect x="{x}" y="{ym}" width="{w}" height="{bh}" rx="12" fill="{PANEL}" stroke="{BORDER}"/>'
        o += icon(IC_SRC[ic], x + 16, ym + 18, 30, ACCENT)
        o += txt(x + 16, ym + 66, kicker, 10, INK3, MONO, "600", spacing="0.12em")
        o += txt(x + 16, ym + 86, title, 15, INK, SANS, "650")
        o += txt(x + 16, ym + 106, d1, 12, INK2)
        if d2:
            o += txt(x + 16, ym + 122, d2, 12, INK2)
        return o

    def tier(x, w, ic, color, soft, name, title, desc, chips, path):
        o = f'<path d="{rtop(x, ym, w, bh, 12)}" fill="{soft}"/>'
        o += (f'<rect x="{x}" y="{ym}" width="{w}" height="{bh}" rx="12" fill="none" '
              f'stroke="{color}" stroke-opacity="0.42"/>')
        o += f'<path d="M{x+12} {ym} L{x+w-12} {ym}" stroke="{color}" stroke-width="3.2"/>'
        o += icon(IC_SRC[ic], x + 15, ym + 16, 30, color)
        bw = len(name) * 7.2 + 20
        o += pill(x + 15, ym + 54, bw, 18, soft, "none", name.upper(), color, 10)
        o += txt(x + 15, ym + 90, title, 15.5, INK, SANS, "650")
        o += txt(x + 15, ym + 108, desc, 12, INK2)
        cx = x + 15
        for c in chips:
            dw, cs = chip(cx, ym + 120, c, color)
            o += cs
            cx += dw
        o += txt(x + 15, ym + 156, path, 10, INK3, MONO)
        return o

    s.append(endpoint(*boxes["src"], "nvd", "SOURCE", "NVD API v2", "Published and", "modified feeds"))
    s.append(tier(*boxes["bronze"], "bronze", BRONZE, BRONZE_S, "Bronze", "Raw replay log",
                  "Raw NVD pages, landed verbatim.", ["append-only", "immutable"],
                  "feed=/date=/*.ndjson.gz"))
    s.append(tier(*boxes["silver"], "silver", SILVER, SILVER_S, "Silver", "Typed and deduped",
                  "Replace-if-newer by cve_id.", ["idempotent", "offline"],
                  "<dataset>/month=*/data.parquet"))
    s.append(tier(*boxes["gold"], "gold", GOLD, GOLD_S, "Gold", "Star + marts",
                  "Full rebuild, one transaction.", ["crash-safe", "full rebuild"],
                  "data/warehouse.duckdb"))
    s.append(endpoint(*boxes["cons"], "cons", "SERVE", "Snapshot + API", "FastAPI read API,", "5-tab console"))

    ay = ym + bh / 2
    s.append(arrow(170 + 8, 216 - 8, ay, BRONZE, "sweep"))
    s.append(arrow(426 + 8, 472 - 8, ay, SILVER, "transform"))
    s.append(arrow(682 + 8, 728 - 8, ay, GOLD, "rebuild"))
    s.append(arrow(938 + 8, 984 - 8, ay, ACCENT, "publish"))

    # feeds
    fy_head = ym + bh + 40
    s.append(txt(20, fy_head, "REFERENCE ENRICHMENT  —  separate daily jobs, folded into silver",
                 11, INK3, MONO, "600", spacing="0.08em"))
    s.append(f'<line x1="20" y1="{fy_head+10}" x2="{W-20}" y2="{fy_head+10}" stroke="{BORDER}"/>')
    fy = fy_head + 24
    fh = 88
    feeds = [("kev", FACT, FACT_S, "CISA KEV", "known-exploited", "silver/kev/data.parquet"),
             ("epss", GOLD, GOLD_S, "FIRST.org EPSS", "exploit probability", "silver/epss/data.parquet"),
             ("cwe", DIM, DIM_S, "MITRE CWE", "weakness catalog", "silver/cwe_catalog/data.parquet"),
             ("cpe", ACCENT, BRIDGE_S, "NVD CPE dictionary", "bulk mirror + resolve", "silver/cpe_dictionary/data.parquet")]
    fw = (W - 40 - 3 * 12) / 4
    for i, (ic, col, soft, name, sub, path) in enumerate(feeds):
        fx = 20 + i * (fw + 12)
        s.append(f'<rect x="{fx}" y="{fy}" width="{fw:.1f}" height="{fh}" rx="10" fill="#ffffff" stroke="{BORDER}"/>')
        s.append(f'<path d="M{fx} {fy+10} L{fx} {fy+fh-10}" stroke="{col}" stroke-width="3"/>')
        s.append(icon(FEED_IC[ic], fx + 14, fy + 14, 20, col, 1.5, src=20))
        s.append(txt(fx + 42, fy + 24, name, 13, INK, SANS, "650"))
        s.append(txt(fx + 42, fy + 39, sub.upper(), 9.5, INK3, MONO, "600", spacing="0.05em"))
        s.append(txt(fx + 14, fy + 60, path, 10, INK2, MONO))
        s.append(pill(fx + 14, fy + 68, 44, 15, soft, "none", "daily", col, 9.5))

    # orchestration
    oy = fy + fh + 24
    oh = 46
    s.append(f'<rect x="20" y="{oy}" width="{W-40}" height="{oh}" rx="10" fill="{PANEL}" stroke="{BORDER}"/>')
    s.append(txt(36, oy + oh / 2 + 4.5, "python -m src.pipeline", 13, ACCENT, MONO, "700"))
    items = ["bronze → silver → gold → publish", "every stage → runs ledger",
             'StageLock("pipeline") — no overlap', "last_run advances only after gold"]
    ix = 250
    for it in items:
        s.append(f'<circle cx="{ix}" cy="{oy+oh/2}" r="3" fill="{ACCENT}"/>')
        s.append(txt(ix + 10, oy + oh / 2 + 4.2, it, 12, INK2, SANS))
        ix += len(it) * 6.7 + 34

    H = oy + oh + 24
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H:.0f}" '
            f'width="{W}" height="{H:.0f}" font-family="{SANS}">')
    head += f'<rect x="0" y="0" width="{W}" height="{H:.0f}" fill="{BG}"/>'
    head += txt(20, 0, "", 1, BG)  # noop
    return head + "".join(s) + "</svg>"


# =====================================================================================
# 2) WAREHOUSE ERD
# =====================================================================================
HEADER_H, ROWH, GROUP_H = 33, 19, 17

entities = {
    "cpe_dim": dict(role="dim", x=20, y=34, cols=[
        ("cpe_key", "pk", "varchar md5"), ("part", "", ""), ("vendor", "", ""), ("product", "", ""),
        ("version", "", ""), ("update", "", ""), ("edition", "", ""), ("target_software", "", ""),
        ("target_hardware", "", ""), ("cpe_title", "", "null"), ("is_deprecated", "", "null")]),
    "cwe_dim": dict(role="dim", x=20, y=372, cols=[
        ("cwe_id", "pk", ""), ("cwe_name", "", "null"), ("abstraction", "", "null"), ("description", "", "null")]),
    "date_dim": dict(role="dim", x=298, y=20, cols=[
        ("date_key", "pk", "YYYYMMDD"), ("full_date", "", ""), ("year", "", ""), ("quarter", "", ""),
        ("month", "", ""), ("month_name", "", ""), ("day", "", ""), ("day_of_week", "", ""), ("is_weekend", "", "")]),
    "cve_cpe_bridge": dict(role="bridge", x=298, y=300, cols=[
        ("cve_id", "fk", ""), ("cpe_key", "fk", ""), ("version_start_including", "", "null"),
        ("version_start_excluding", "", "null"), ("version_end_including", "", "null"),
        ("version_end_excluding", "", "null"), ("is_vulnerable", "", "")]),
    "cve_cwe_bridge": dict(role="bridge", x=298, y=520, cols=[
        ("cve_id", "fk", ""), ("cwe_id", "fk", ""), ("cwe_type", "", "Pri/Sec")]),
    "cve_fact": dict(role="fact", wide=True, x=602, y=20, groups=[
        ("grain", [("cve_id", "pk", "")]),
        ("date FKs -> date_dim", [("published_date_key", "fk", ""), ("last_modified_date_key", "fk", "null"),
                                  ("first_ingested_date_key", "fk", "null")]),
        ("attributes", [("vuln_status", "", "null"), ("source_identifier", "", "null"),
                        ("is_rejected", "", ""), ("description", "", "")]),
        ("breadth measures", [("product_count", "", ""), ("cwe_count", "", ""), ("reference_count", "", "")]),
        ("reference flags", [("has_patch_ref", "", ""), ("has_exploit_ref", "", ""), ("has_vendor_advisory", "", "")]),
        ("headline CVSS", [("base_score", "", "null"), ("base_severity", "", "null"), ("attack_vector", "", "null"),
                           ("attack_complexity", "", "null"), ("privileges_required", "", "null"), ("user_interaction", "", "null")]),
        ("secondary + effective CVSS", [("secondary_base_score", "", "null"), ("secondary_base_severity", "", "null"),
                                        ("secondary_cvss_version", "", "null"), ("secondary_source_identifier", "", "null"),
                                        ("secondary_scorer_count", "", ""), ("score_provenance", "", "NVD|SEC|NONE"),
                                        ("effective_base_score", "", "null"), ("effective_base_severity", "", "null")]),
        ("KEV signals", [("is_kev", "", ""), ("kev_date_added", "", "null"), ("kev_due_date", "", "null"),
                         ("known_ransomware_use", "", "")]),
        ("EPSS signals", [("epss_score", "", "null"), ("epss_percentile", "", "null"), ("epss_score_date", "", "null")]),
    ]),
    "kev_dim": dict(role="dim", x=906, y=20, cols=[
        ("cve_id", "pk", "= fact"), ("vulnerability_name", "", "null"),
        ("short_description", "", "null"), ("required_action", "", "null")]),
    "cve_cvss_bridge": dict(role="bridge", x=906, y=212, cols=[
        ("cve_id", "fk", ""), ("cvss_key", "fk", ""), ("source_type", "", "Pri/Sec"), ("source_identifier", "", "null")]),
    "cve_reference_bridge": dict(role="bridge", x=906, y=430, cols=[
        ("cve_id", "fk", ""), ("url", "", ""), ("source", "", "null"), ("tags", "", "varchar[]")]),
    "cvss_dim": dict(role="dim", x=1184, y=214, cols=[
        ("cvss_key", "pk", "md5"), ("cvss_version", "", ""), ("vector_string", "", ""), ("attack_vector", "", "null"),
        ("attack_complexity", "", "null"), ("privileges_required", "", "null"), ("user_interaction", "", "null"),
        ("scope", "", "null"), ("confidentiality_impact", "", "null"), ("integrity_impact", "", "null"),
        ("availability_impact", "", "null"), ("base_severity", "", "null"), ("base_score", "", "null"),
        ("exploitability_score", "", "null"), ("impact_score", "", "null")]),
}

rels = [
    ("cve_fact", "L", "many", "date_dim", "R", "one", "3 roles"),
    ("cve_cpe_bridge", "L", "many", "cpe_dim", "R", "one", ""),
    ("cve_cpe_bridge", "R", "many", "cve_fact", "L", "one", ""),
    ("cve_cwe_bridge", "L", "many", "cwe_dim", "R", "one", ""),
    ("cve_cwe_bridge", "R", "many", "cve_fact", "L", "one", ""),
    ("cve_cvss_bridge", "R", "many", "cvss_dim", "L", "one", ""),
    ("cve_cvss_bridge", "L", "many", "cve_fact", "R", "one", ""),
    ("cve_reference_bridge", "L", "many", "cve_fact", "R", "one", ""),
    ("kev_dim", "L", "one", "cve_fact", "R", "one", "1:1 subset"),
]

ROLE = {"fact": (FACT, FACT_S), "dim": (DIM, DIM_S), "bridge": (BRIDGE, BRIDGE_S)}


def ent_rows(e):
    if "groups" in e:
        return [r for _, rows in e["groups"] for r in rows], e["groups"]
    return e["cols"], None


def ent_height(e):
    if "groups" in e:
        h = HEADER_H + 4
        for _, rows in e["groups"]:
            h += GROUP_H + len(rows) * ROWH
        return h + 8
    return HEADER_H + 4 + len(e["cols"]) * ROWH + 8


def sign(v):
    return -1 if v < 0 else (1 if v > 0 else 1)


def erd_svg():
    # geometry
    for name, e in entities.items():
        e["w"] = 264 if e.get("wide") else 232
        e["h"] = ent_height(e)

    def cx_edge(e, side):
        return e["x"] if side == "L" else e["x"] + e["w"]

    def cy(e):
        return e["y"] + e["h"] / 2

    parts = []
    # bounds
    minx = min(e["x"] for e in entities.values()) - 60
    maxx = max(e["x"] + e["w"] for e in entities.values()) + 20
    miny = min(e["y"] for e in entities.values()) - 20
    maxy = max(e["y"] + e["h"] for e in entities.values()) + 20
    W = maxx - minx
    H = maxy - miny
    off_x, off_y = -minx, -miny

    # --- connectors first (under cards); labels drawn last (on top) ---
    conn = []
    labels = []
    for a, ae, ac, b, be, bc, label in rels:
        A, B = entities[a], entities[b]
        ca, cb = cy(A), cy(B)
        midY = (ca + cb) / 2
        pad = 22
        ay = max(A["y"] + pad, min(A["y"] + A["h"] - pad, midY))
        by = max(B["y"] + pad, min(B["y"] + B["h"] - pad, midY))
        ax, bx = cx_edge(A, ae) + off_x, cx_edge(B, be) + off_x
        ay += off_y
        by += off_y
        midX = (ax + bx) / 2
        pts = f"{ax},{ay} {midX},{ay} {midX},{by} {bx},{by}"
        conn.append(f'<polyline points="{pts}" fill="none" stroke="{ELINE}" stroke-width="1.5"/>')

        def marker(x, y, ldir, kind):
            k, hh = 11, 6.5
            if kind == "many":
                apex = x + k * ldir
                return (f'<path d="M{apex} {y} L{x} {y-hh} M{apex} {y} L{x} {y} M{apex} {y} L{x} {y+hh}" '
                        f'fill="none" stroke="{ELINE}" stroke-width="1.5"/>')
            bx2 = x + k * ldir
            return f'<path d="M{bx2} {y-hh} L{bx2} {y+hh}" fill="none" stroke="{ELINE}" stroke-width="1.5"/>'

        conn.append(marker(ax, ay, sign(midX - ax), ac))
        conn.append(marker(bx, by, sign(midX - bx), bc))
        if label:
            lw = len(label) * 6.4 + 12
            ly = (ay + by) / 2
            labels.append(f'<rect x="{midX-lw/2:.1f}" y="{ly-11:.1f}" width="{lw:.1f}" height="15" rx="4" fill="{BG}" stroke="{BORDER}"/>')
            labels.append(txt(midX, ly, label, 10.5, ELABEL, MONO, "400", "middle"))

    # --- entity cards ---
    for name, e in entities.items():
        x, y = e["x"] + off_x, e["y"] + off_y
        w, h = e["w"], e["h"]
        col, soft = ROLE[e["role"]]
        parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{SURF}" stroke="{col}" stroke-opacity="0.75"/>')
        parts.append(f'<path d="{rtop(x, y, w, HEADER_H, 10)}" fill="{soft}"/>')
        parts.append(f'<line x1="{x}" y1="{y+HEADER_H}" x2="{x+w}" y2="{y+HEADER_H}" stroke="{col}" stroke-opacity="0.4"/>')
        parts.append(txt(x + 11, y + 21, name, 13, col, MONO, "700"))
        role_txt = e["role"].upper()
        pw = len(role_txt) * 6.2 + 12
        parts.append(f'<rect x="{x+w-11-pw}" y="{y+9}" width="{pw}" height="15" rx="7.5" fill="{SURF}" stroke="{col}" stroke-opacity="0.7"/>')
        parts.append(txt(x + w - 11 - pw / 2, y + 19.5, role_txt, 9, col, MONO, "600", "middle", spacing="0.08em"))

        cur = y + HEADER_H + 4
        rows, groups = ent_rows(e)
        if groups:
            for gname, grows in groups:
                parts.append(txt(x + 11, cur + 12, gname, 9, INK3, MONO, "600", spacing="0.1em"))
                cur += GROUP_H
                for cn, mk, tp in grows:
                    cur = draw_row(parts, x, w, cur, cn, mk, tp)
        else:
            for cn, mk, tp in e["cols"]:
                cur = draw_row(parts, x, w, cur, cn, mk, tp)

    body = "".join(conn) + "".join(parts) + "".join(labels)
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W:.0f} {H:.0f}" '
            f'width="{W:.0f}" height="{H:.0f}" font-family="{SANS}">')
    head += f'<rect x="0" y="0" width="{W:.0f}" height="{H:.0f}" fill="{BG}"/>'
    return head + body + "</svg>"


def draw_row(parts, x, w, cur, cn, mk, tp):
    base = cur + 13
    nullable = tp == "null"
    if mk == "pk":
        parts.append(txt(x + 9, base, "PK", 9.5, GOLD, MONO, "700"))
    elif mk == "fk":
        parts.append(txt(x + 9, base, "FK", 9.5, ACCENT, MONO, "700"))
    else:
        parts.append(txt(x + 9, base, "·", 9.5, INK3, MONO, "700"))
    parts.append(txt(x + 27, base, cn, 11.5, INK2 if nullable else INK, MONO))
    if tp:
        parts.append(txt(x + w - 11, base, tp, 10, INK3, MONO, "400", "end"))
    return cur + ROWH


os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "pipeline_flow.svg"), "w", encoding="utf-8") as f:
    f.write(pipeline_svg())
with open(os.path.join(OUT, "warehouse_erd.svg"), "w", encoding="utf-8") as f:
    f.write(erd_svg())
print("wrote:", os.path.join(OUT, "pipeline_flow.svg"))
print("wrote:", os.path.join(OUT, "warehouse_erd.svg"))
