"""The React console is the only UI: FastAPI serves its static build and the API, nothing else.

These tests pin the delivery contract (DESIGN.md "Frontend build & delivery"):
the shell and every hashed asset resolve, legacy UI routes land on the shell,
no Python template/UI framework is imported or installed, and the committed
build makes no network call outside the auditor's own origin.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.engine.audit_ledger import AuditLedger
from src.engine.pipeline import AgentCircuitBreaker, AuditEngine
from src.engine.policy import PolicyStore

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
UI = SRC / "ui"

# Server-side HTML/UI stacks that must not come back (module roots and fully qualified names).
FORBIDDEN_MODULES = {
    "jinja2", "mako", "chameleon", "genshi", "django", "flask", "streamlit", "gradio",
    "dash", "nicegui", "panel", "bokeh", "plotly", "reflex", "pywebio", "htmlmin",
    "fastapi.templating", "starlette.templating",
}
FORBIDDEN_NAMES = {"HTMLResponse", "Jinja2Templates", "TemplateResponse"}


@pytest.fixture()
def client(store: PolicyStore, classifier: Any) -> Any:
    from src.main import create_app

    eng = AuditEngine(
        store,
        classifier,
        ledger=AuditLedger(segment_id="console-test"),
        breaker=AgentCircuitBreaker(window=20, threshold=3, cooldown=5, probes=2),
    )
    with TestClient(create_app(eng)) as c:
        yield c


def test_root_serves_react_shell(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers.get("cache-control") == "no-cache"
    assert '<div id="root"></div>' in r.text
    assert "<title>Yubi Voice Guard</title>" in r.text
    # A React shell, not a server-rendered page: no data is baked into the HTML.
    assert "/v1/" not in r.text


def test_every_asset_resolves(client: TestClient) -> None:
    shell = client.get("/").text
    refs = re.findall(r'(?:src|href)="(/assets/[^"]+)"', shell)
    js = [a for a in refs if a.endswith(".js")]
    css = [a for a in refs if a.endswith(".css")]
    assert js and css
    for a in refs:
        r = client.get(a)
        assert r.status_code == 200, a
    # Fonts are bundled and referenced relatively from the stylesheet.
    sheet = client.get(css[0]).text
    fonts = set(re.findall(r"url\((/assets/[^)]+\.woff2?)\)", sheet))
    assert fonts, "the stylesheet should reference bundled IBM Plex fonts"
    for f in fonts:
        assert client.get(f).status_code == 200, f
    assert "/v1/overview" in client.get(js[0]).text
    assert client.get("/assets/does-not-exist.js").status_code == 404


@pytest.mark.parametrize("path", ["/ui", "/ui/", "/dashboard", "/dashboard.html"])
def test_legacy_ui_routes_redirect_to_console(client: TestClient, path: str) -> None:
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 308
    assert r.headers["location"] == "/"


def test_api_contract_still_served(client: TestClient) -> None:
    assert client.get("/healthz").json()["ok"] is True
    assert client.get("/v1/overview").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{a.name}" for a in node.names)
            found.update(a.name for a in node.names)
    return found


def test_no_python_ui_or_template_engine_imported() -> None:
    offenders: list[str] = []
    for py in sorted(SRC.rglob("*.py")):
        for name in _imports(ast.parse(py.read_text(encoding="utf-8"), filename=str(py))):
            root = name.split(".")[0]
            if root in FORBIDDEN_MODULES or name in FORBIDDEN_MODULES or name.split(".")[-1] in FORBIDDEN_NAMES:
                offenders.append(f"{py.relative_to(ROOT)}: {name}")
    assert offenders == []
    # The only HTML the server has is the prebuilt shell; no template directories remain.
    assert sorted(p.relative_to(UI).as_posix() for p in UI.glob("*.html")) == ["dashboard.html"]
    assert not any(p.is_dir() and p.name == "templates" for p in SRC.rglob("*"))


def test_no_ui_framework_in_pinned_requirements() -> None:
    # requirements-dev.txt (static analysis only) is not copied into the Docker image.
    reqs = [ROOT / "requirements.txt", *[p for p in [ROOT / "requirements-dev.txt"] if p.exists()]]
    assert reqs[0].exists()
    for req in reqs:
        names = {
            re.split(r"[=<>!~ ]", line.strip(), maxsplit=1)[0].lower().replace("_", "-")
            for line in req.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        assert not names & {m for m in FORBIDDEN_MODULES if "." not in m}, req.name


def test_build_makes_no_external_requests() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in UI.rglob("*") if p.suffix in {".html", ".js", ".css"})
    assert "fonts.googleapis" not in text and "fonts.gstatic" not in text
    urls = set(re.findall(r"https?://[^\s\"'`)]+", text))
    # Allowed: the SVG XML namespace (an identifier, never fetched) and React's own
    # error-decoder link that appears only inside thrown error messages.
    allowed = re.compile(r"^http://www\.w3\.org/|^https://react\.dev/errors/")
    assert {u for u in urls if not allowed.match(u)} == set()
