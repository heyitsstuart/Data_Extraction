"""Contract tests for the security-ops console shell (issue 152) — HTTP seam only.

The console is the redesigned frontend accepted in #143 (design D) and specified in #148:
five deep-linkable tabs over two layout archetypes, sharing one CVE-detail component, one
row component, one filter-relative chip helper and one error surface. Its *pure* primitives
— the chips, the row, the detail, and the selection/URL mapping the deep links ride on —
are unit-tested under ``node --test`` (everything in tests/js/ — the shell's primitives and
the Console tab's overview and the KEV worklist's own rules — driven from here so one
``pytest`` run covers both languages). The DOM plumbing between them (click and popstate listeners,
innerHTML writes) has no automated cover: per issue 138's standing decision there is no
browser automation in this suite, so it is verified by driving a real browser by hand.

What this module pins are the contracts a static, hosted console depends on and that no
JS unit test can see:

* every tab is a real, served URL — a tab bar whose links 404 is not deep-linkable,
* every page carries the *same* tab bar, so the shell cannot drift page by page,
* every page marks exactly one tab as current — its own,
* the console declares no bundle datasets, so no tab pays the 35 MB DuckDB-WASM load
  (the JSON-API-only pattern established in issue 151),
* every page ships the banner element in its static HTML, so a failure before any module
  loads still has somewhere visible to land (map requirement #2),
* no page reaches an external origin at load time (issue #145: the CDN was the bug),
* pages and the shell module are validated by their own content, so shipping a fix
  reaches the browser without waiting for a publish (issue 162),
* the throwaway prototype the console subsumes is gone.
"""

import pathlib
import re
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

from src.serve.app import create_app

# Reuse the published-snapshot fixture machinery from the products tests, as the legacy
# dashboard tests do: a real (tiny) warehouse published into a temp serve root.
from tests.test_serve_products import serve_root  # noqa: F401  (pytest fixture)

# The console's information architecture, stated by the test rather than read off the
# pages: five tabs (#148), each a page that must exist and must appear in every tab bar.
TABS = [
    ("index.html", "Console"),
    ("kev.html", "KEV worklist"),
    ("products.html", "Products"),
    ("analytics.html", "Analytics"),
    ("methodology.html", "Methodology"),
]

# Which layout archetype each tab uses (#148): the split-pane workbench (filter/list left,
# shared detail right) or the full-width document.
ARCHETYPE = {
    "index.html": "split",
    "kev.html": "split",
    "products.html": "split",
    "analytics.html": "doc",
    "methodology.html": "doc",
}

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

_TAB_BAR = re.compile(r'<nav class="tabs">(.*?)</nav>', re.DOTALL)
_CURRENT = re.compile(r'<a href="([^"]+)"\s+aria-current="page">')
_META_DATASETS = re.compile(r'<meta\s+name="datasets"\s+content="([^"]*)"', re.IGNORECASE)
_EXTERNAL_URL = re.compile(r'https?://[^\s"\'`)]+')


@pytest.fixture
def client(serve_root):  # noqa: F811 — pytest fixture injection
    with TestClient(create_app(serve_root)) as c:
        yield c


def _page(client, name):
    r = client.get(f"/dashboards/console/{name}")
    assert r.status_code == 200, name
    assert r.headers["content-type"].startswith("text/html"), name
    # Line endings are not content. These are static files served straight off disk, and a
    # working copy where one page checked out CRLF and its siblings LF must not read as five
    # pages whose shared tab bar has drifted apart.
    return r.text.replace("\r\n", "\n")


def test_every_tab_is_a_served_page(client):
    for name, _ in TABS:
        _page(client, name)


def test_the_console_root_serves_its_first_tab(client):
    r = client.get("/dashboards/console/")
    assert r.status_code == 200
    assert "CVE Console" in r.text


def test_every_page_carries_the_same_tab_bar(client):
    # One shell, not five: the tab bar is duplicated static HTML (so it paints without JS),
    # which only stays honest if the duplicates are pinned identical. Normalising away
    # aria-current is what leaves the *links* — the shared part — under comparison.
    bars = {}
    for name, _ in TABS:
        bar = _TAB_BAR.search(_page(client, name))
        assert bar, f"{name} has no tab bar"
        bars[name] = bar.group(1).replace(' aria-current="page"', "")
    assert len(set(bars.values())) == 1, f"tab bars have drifted apart: {bars}"


def test_the_tab_bar_links_to_every_tab_and_nothing_else(client):
    bar = _TAB_BAR.search(_page(client, "index.html")).group(1)
    hrefs = re.findall(r'<a href="([^"]+)"', bar)
    assert hrefs == [name for name, _ in TABS]
    for name, label in TABS:
        assert label in bar, f"{name} has no label in the tab bar"


def test_each_page_marks_exactly_one_tab_current_and_it_is_its_own(client):
    for name, _ in TABS:
        current = _CURRENT.findall(_page(client, name))
        assert current == [name], f"{name} marks {current} as the current tab"


def test_each_page_uses_one_of_the_two_layout_archetypes(client):
    for name, archetype in ARCHETYPE.items():
        html = _page(client, name)
        assert f'<main class="{archetype}">' in html, name
        other = "doc" if archetype == "split" else "split"
        assert f'<main class="{other}">' not in html, name


def test_the_workbench_pages_ship_both_panes(client):
    # Archetype A's whole point is that selecting a CVE never loses your place in the list,
    # which needs the list and the detail to be siblings that persist — not one replacing
    # the other. Both panes are in the static skeleton.
    for name, archetype in ARCHETYPE.items():
        if archetype != "split":
            continue
        html = _page(client, name)
        assert 'class="list"' in html and 'id="list"' in html, name
        assert 'id="detail"' in html, name


def test_the_console_declares_no_bundle_datasets(client):
    # Issue 151's pattern: an empty declaration is the page's statement that it answers
    # from the JSON read API and never boots DuckDB-WASM. The whole console is JSON-only.
    for name, _ in TABS:
        m = _META_DATASETS.search(_page(client, name))
        assert m, f"{name} carries no <meta name='datasets'> declaration"
        assert m.group(1).strip() == "", f"{name} declares bundle datasets: {m.group(1)}"


def test_every_page_ships_the_banner_and_the_freshness_mark_in_static_html(client):
    # The banner must exist before any module runs: a failure that stops the module from
    # loading at all would otherwise have nowhere visible to land (map requirement #2).
    for name, _ in TABS:
        html = _page(client, name)
        assert '<div class="banner">' in html, name
        assert 'class="freshness"' in html, name


def test_pages_load_no_third_party_assets(client):
    # #145: the CDN unreachable at load time was the blank-dashboards bug, so no console
    # page may name an external origin at all.
    for name, _ in TABS:
        external = _EXTERNAL_URL.findall(_page(client, name))
        assert external == [], f"{name}: external URLs present: {external}"


def test_pages_never_hardcode_bundle_urls_or_snapshot_ids(client):
    for name, _ in TABS:
        assert "/bundle/" not in _page(client, name), name


# --- the Console tab (issue 153) --------------------------------------------------------

def test_the_console_tab_names_the_four_endpoints_it_reads(client):
    # The tab's data dependencies, pinned like vendors.html's: the recent-activity feed
    # (#144), the KPI row, the trend, and the top of the KEV ranking (#146). A rename on
    # either side fails here rather than silently emptying a panel in a browser.
    html = _page(client, "index.html")
    for path in ("/activity/recent", "/stats/headline", "/aggregates/severity-trends",
                 "/kev/deadlines?limit=5"):
        assert path in html, path
    for r in (client.get("/activity/recent"), client.get("/kev/deadlines?limit=5"),
              client.get("/stats/headline"), client.get("/aggregates/severity-trends")):
        assert r.status_code == 200


def test_the_console_tab_charts_from_the_vendored_echarts(client):
    # Map requirement 3: no chart may depend on a CDN at render time. This is the first
    # console tab with a chart, so it is the first to load ECharts — same-origin (#145).
    assert 'src="../vendor/echarts.min.js"' in _page(client, "index.html")
    r = client.get("/dashboards/vendor/echarts.min.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]


def test_the_console_tab_ships_its_navigator_chrome_in_static_html(client):
    # The strand switch and the filter chips are chrome, so like the tab bar and the banner
    # they paint before any module runs (map requirement 2).
    html = _page(client, "index.html")
    assert 'data-strand="new"' in html and 'data-strand="active"' in html
    assert 'data-severity="CRITICAL"' in html and "data-kev" in html


def test_the_console_tab_and_its_modules_are_served(client):
    for asset in ("index.html", "overview.js"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset


def test_the_overview_dashboard_the_console_tab_replaces_is_retired(client):
    # Issue 153 folds the old /dashboards/index.html overview into this tab. The URL keeps
    # answering as a forwarding address (tests/test_serve_dashboards.py pins that), but it
    # is no longer a dashboard: it declares no datasets and draws nothing.
    legacy = client.get("/dashboards/index.html").text
    assert "console/index.html" in legacy
    assert "echarts" not in legacy


# --- the KEV worklist tab (issue 154) ---------------------------------------------------

def test_the_kev_tab_names_the_two_endpoints_it_reads(client):
    # The whole worklist (no ?limit= — the mart is one row per KEV CVE) plus the KPI row the
    # unpatched-KEV headline comes off. A rename on either side fails here rather than
    # silently emptying the tab in a browser.
    html = _page(client, "kev.html")
    for path in ("/kev/deadlines", "/stats/headline"):
        assert path in html, path
    for r in (client.get("/kev/deadlines"), client.get("/stats/headline")):
        assert r.status_code == 200


def test_the_kev_tab_ships_its_navigator_chrome_in_static_html(client):
    # Like the tab bar and the banner, the filter chips and the headline strip paint before
    # any module runs (map requirement 2).
    html = _page(client, "kev.html")
    assert "data-ransomware" in html and "data-nopatch" in html
    assert 'data-severity="CRITICAL"' in html
    assert 'id="kev-headline"' in html


def test_the_kev_tab_offers_no_way_to_filter_by_the_deadline(client):
    # Issue 146 demoted "overdue" from a KPI to per-row context: it is true of 99.6% of the
    # catalog, so as a headline it cries wolf. A filter chip for it would promote the
    # deadline straight back into being the thing the worklist is organised around.
    filters = re.search(r'<div class="lfilters".*?</div>', _page(client, "kev.html"),
                        re.DOTALL)
    assert filters, "the KEV tab has no filter row"
    labels = re.findall(r'aria-pressed="false">([^<]+)</button>', filters.group(0))
    assert labels == ["RANSOM", "no patch", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert "overdue" not in filters.group(0).lower()


def test_the_kev_tab_and_its_module_are_served(client):
    for asset in ("kev.html", "kev.js"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset


def test_the_remediation_dashboard_the_kev_tab_replaces_is_retired(client):
    # Issue 154 folds remediation.html's KEV deadline worklist into this tab. The URL keeps
    # answering as a forwarding address (tests/test_serve_dashboards.py pins that), but it
    # is no longer a dashboard: it declares no datasets and draws nothing.
    legacy = client.get("/dashboards/remediation.html").text
    assert "console/kev.html" in legacy
    assert "echarts" not in legacy


# --- the Products tab (issue 155) -------------------------------------------------------

def test_the_products_tab_names_the_two_endpoints_it_reads(client):
    # The autocomplete and the lookup itself. A rename on either side fails here rather than
    # silently leaving the tab unable to answer the site's most common question.
    html = _page(client, "products.html")
    for path in ("/products/suggest", "/products/lookup"):
        assert path in html, path
    assert client.get("/products/suggest", params={"q": "alpha"}).status_code == 200
    assert client.get("/products/lookup",
                      params={"vendor": "acme", "product": "alpha"}).status_code == 200


def test_the_products_tab_ships_its_search_chrome_in_static_html(client):
    # Like the tab bar and the banner, both boxes and the suggestion list paint before any
    # module runs (map requirement 2).
    html = _page(client, "products.html")
    assert 'id="product-q"' in html and 'id="version-q"' in html
    assert 'id="suggest"' in html


def test_the_products_tab_leaves_the_version_optional(client):
    # The two questions the tab answers — "what has ever affected this product" and "what
    # covers what I am running" — differ only by whether that box is filled, so requiring it
    # would delete one of them. The endpoint treats a blank version as no version.
    version_input = re.search(r'<input id="version-q"[^>]*>', _page(client, "products.html"))
    assert version_input, "the products tab has no version box"
    assert "required" not in version_input.group(0)
    assert "optional" in version_input.group(0).lower()


def test_the_products_tab_and_its_module_are_served(client):
    for asset in ("products.html", "products.js"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset


# --- the Analytics tab (issue 157) ------------------------------------------------------

def test_the_analytics_tab_names_the_six_endpoints_it_reads(client):
    # One call behind each reading, plus the KPI row the unscored callout is computed from.
    # The three the ticket named (#148) and the two carried here rather than dropped: patch
    # availability, left by the KEV worklist (#154), and the attack-vector distribution,
    # left by Methodology (#156). A rename on either side fails here rather than silently
    # emptying a panel in a browser.
    html = _page(client, "analytics.html")
    for path in ("/stats/headline", "/aggregates/severity-trends", "/aggregates/cwe-top-25",
                 "/aggregates/vendors", "/aggregates/remediation",
                 "/aggregates/exploitability"):
        assert path in html, path
        assert client.get(path).status_code == 200, path


def test_the_analytics_tab_charts_from_the_vendored_echarts(client):
    # Map requirement 3: no chart may depend on a CDN at render time. This is the tab with
    # five of them.
    assert 'src="../vendor/echarts.min.js"' in _page(client, "analytics.html")


def test_the_analytics_tab_draws_its_products_from_the_bounded_top_n(client):
    # Issue 151: the product ranking is the one bounded aggregate. The tab asks for the
    # endpoint's own default — no ?limit= of its own, which would be a second opinion about
    # how many bars a ranking has — and gets a top-N rather than the 120,763-row mart the
    # retired vendors.html used to range-read in-browser (prototype finding #6).
    html = _page(client, "analytics.html")
    assert re.search(r'"/aggregates/vendors"', html), "the call is not the bare endpoint"
    assert len(client.get("/aggregates/vendors").json()["items"]) <= 20


def test_the_analytics_tab_says_what_it_is_in_static_html(client):
    # Like the tab bar and the banner: the document's own heading paints even if the module
    # never loads, so the page is never a blank slab under a banner (map requirement 2).
    html = _page(client, "analytics.html")
    assert "<h2>Analytics</h2>" in html
    assert 'id="doc"' in html


def test_the_analytics_tab_and_its_module_are_served(client):
    for asset in ("analytics.html", "analytics.js"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset


def test_the_three_dashboards_the_analytics_tab_replaces_are_retired(client):
    # Issue 157 folds severity trends, weaknesses and vendors into this one document. Their
    # URLs keep answering as forwarding addresses (tests/test_serve_dashboards.py pins
    # that), but they are no longer dashboards: no datasets, no charts.
    for name in ("severity-trends.html", "weaknesses.html", "vendors.html"):
        legacy = client.get(f"/dashboards/{name}").text
        assert "console/analytics.html" in legacy, name
        assert "echarts" not in legacy, name


# --- the Methodology tab (issue 156) ----------------------------------------------------

def test_the_methodology_tab_names_the_endpoints_it_reads(client):
    # Five calls, each behind one statement the page makes: the manifest (provenance), the
    # catalog totals, the CVSS scoring composition, NVD's analysis coverage, and the feed's
    # own suppression rule. A rename on either side fails here rather than silently leaving
    # the provenance page unable to state its provenance.
    html = _page(client, "methodology.html")
    for path in ("/health", "/stats/headline", "/aggregates/methodology",
                 "/aggregates/exploitability", "/activity/recent?limit=1"):
        assert path in html, path
        assert client.get(path).status_code == 200, path


def test_the_methodology_tab_reads_every_freshness_mark_the_snapshot_publishes(client):
    # The drift check across the language seam. The manifest's high-water marks are produced
    # in src/publish/snapshot.py and displayed by console/methodology.js, which names each
    # one it reads; a mark added to the manifest without a source row here would simply
    # never be shown, and this page would be quietly incomplete about staleness.
    marks = client.get("/downloads").json()["freshness"]
    assert marks, "the snapshot publishes no freshness marks at all"
    module = client.get("/dashboards/console/methodology.js").text
    for key in marks:
        assert f'"{key}"' in module, f"methodology.js reads no source for the {key} mark"


def test_the_methodology_tab_writes_no_provenance_into_the_page(client):
    # The tab's whole discipline (#156): a hosted page that states its own freshness from a
    # figure baked into the file keeps stating it long after it stopped being true. So no
    # value this snapshot is currently serving as provenance may appear as a literal in
    # either the page or its module — the snapshot id, the build timestamp, or any freshness
    # mark. (A *historical* date may: the module names the mass-reindex event its
    # suppression rule exists for, which is history and cannot go stale.)
    health = client.get("/health").json()
    served = [health["snapshot_id"], health["build_timestamp"],
              *(v for v in health["high_water_marks"].values() if v)]
    assert len(served) > 2, "the snapshot advertises almost no provenance to check against"
    for path in ("methodology.html", "methodology.js"):
        text = client.get(f"/dashboards/console/{path}").text
        for value in served:
            assert value not in text, f"{path} hardcodes the served value {value!r}"


def test_the_methodology_tabs_limitations_name_slices_the_page_actually_loads(client):
    # The two halves of this tab meet at a string: methodology.html registers each call with
    # sliceLoader under a key, and each limitation in methodology.js names the keys whose
    # figures it carries so it can say when they could not be loaded. A rename on one side
    # would silently leave a caveat unable to report its own failure — on the one page whose
    # subject is telling "not measured" apart from "not loaded".
    registered = set(re.findall(r'slice\("(\w+)"', _page(client, "methodology.html")))
    module = client.get("/dashboards/console/methodology.js").text
    needed = set(re.findall(r'"(\w+)"',
                            " ".join(re.findall(r"needs:\s*\[([^\]]*)\]", module))))
    assert registered, "the methodology page registers no slices"
    assert needed, "no limitation names the calls it reads"
    assert needed <= registered, f"limitations read calls the page never loads: {needed - registered}"


def test_the_methodology_tab_says_what_it_is_in_static_html(client):
    # Like the tab bar and the banner: the document's own heading paints even if the module
    # never loads, so the page is never a blank slab under a banner (map requirement 2).
    html = _page(client, "methodology.html")
    assert "<h2>Methodology</h2>" in html
    assert 'id="doc"' in html


def test_the_methodology_tab_and_its_module_are_served(client):
    for asset in ("methodology.html", "methodology.js"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset


def test_the_methodology_dashboard_the_tab_replaces_is_retired(client):
    # Issue 156 folds the old methodology.html into this tab, carrying its CVSS scoring
    # composition (as a table — documents state, Analytics draws) and leaving its
    # attack-vector distribution to Analytics (#157). The URL keeps answering as a
    # forwarding address (tests/test_serve_dashboards.py pins that), but it is no longer a
    # dashboard: it declares no datasets and draws nothing.
    legacy = client.get("/dashboards/methodology.html").text
    assert "console/methodology.html" in legacy
    assert "echarts" not in legacy


def test_the_shell_module_and_stylesheet_are_served(client):
    for asset in ("shell.js", "console.css"):
        r = client.get(f"/dashboards/console/{asset}")
        assert r.status_code == 200, asset
        assert r.content, asset


def test_the_shell_module_loads_nothing_from_an_external_origin(client):
    # The shell's only absolute URLs are the outbound links in the CVE detail (NVD's own
    # page for the CVE) — user-followed anchors, never an asset fetched at load time.
    shell = client.get("/dashboards/console/shell.js").text
    for url in _EXTERNAL_URL.findall(shell):
        assert url.startswith("https://nvd.nist.gov/vuln/detail/"), url
        assert f'<a href="{url}' in shell, f"{url} is not an outbound anchor"


def test_pages_and_the_shell_are_validated_by_their_content(client):
    # Issue 162: shipping a new shell.js or console.css must reach the browser without
    # waiting for the next `python -m src.publish`. Validating these by the snapshot id
    # answered 304 off a validator that had never looked at the file — hit for real while
    # building this shell, when a CSS fix appeared not to work.
    snapshot_id = client.get("/health").json()["snapshot_id"]
    for path in ("index.html", "shell.js", "console.css"):
        url = f"/dashboards/console/{path}"
        r = client.get(url)
        assert r.headers["ETag"] != f'"{snapshot_id}"', path
        assert r.headers["Cache-Control"] == "public, no-cache", path
        assert client.get(url, headers={"If-None-Match": r.headers["ETag"]}) \
            .status_code == 304, path


def test_pages_are_served_even_before_a_snapshot_is_published(tmp_path):
    # Static files: the console must load (and show its own empty state at runtime) before
    # anything is published, rather than 503ing like the data routes.
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        assert c.get("/dashboards/console/index.html").status_code == 200


def test_the_prototype_the_console_subsumes_is_retired(client):
    # #143's throwaway prototype answered the look question and its verdict is recorded in
    # the map (#141). The shell is the real thing; two consoles is one too many.
    for name in ("_prototype-console.html", "_prototype-console.NOTES.md"):
        assert client.get(f"/dashboards/{name}").status_code == 404, name


@pytest.mark.skipif(shutil.which("node") is None,
                    reason="node is not installed; the shell's unit tests need it")
def test_shell_primitives_pass_their_unit_tests():
    """Run the shell's node unit tests as part of the Python suite.

    The chip/row/detail/deep-link primitives are JavaScript, so their real tests are
    JavaScript (tests/js/). Driving them from here means ``pytest`` is still the one
    command that says whether the repo is green.

    The files are resolved here rather than handed to ``node --test`` as a glob: a glob
    that matches nothing makes node exit 0 having run no tests, which would turn a
    renamed or deleted test file into a silent pass.
    """
    suite = sorted((_REPO_ROOT / "tests" / "js").glob("*.test.mjs"))
    assert suite, "no JavaScript test files found under tests/js"
    result = subprocess.run(
        ["node", "--test", *(str(p) for p in suite)],
        cwd=_REPO_ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
