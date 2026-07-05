"""Coverage for the configurable CSP frame-ancestors allowlist knob.

`HERMES_WEBUI_CSP_FRAME_ANCESTORS` lets an operator allow specific parent
origins to embed the WebUI in an <iframe> (e.g. an Outio dashboard tab), opt-in
and default-off. When unset the WebUI stays unembeddable ('none'). Origins use
the same http(s) shape as the frame-src knob; invalid values fail closed.
"""

from __future__ import annotations


def test_frame_ancestors_default_is_none(monkeypatch):
    from api.helpers import _build_csp_enforced_policy

    monkeypatch.delenv("HERMES_WEBUI_CSP_FRAME_ANCESTORS", raising=False)
    policy = _build_csp_enforced_policy()
    assert "frame-ancestors 'none'; " in policy


def test_frame_ancestors_allows_configured_origins(monkeypatch):
    from api.helpers import _build_csp_enforced_policy

    monkeypatch.setenv(
        "HERMES_WEBUI_CSP_FRAME_ANCESTORS",
        "http://localhost:3000 https://app.outio.example",
    )
    policy = _build_csp_enforced_policy()
    assert (
        "frame-ancestors 'self' "
        "http://localhost:3000 https://app.outio.example; "
    ) in policy
    assert "frame-ancestors 'none'" not in policy


def test_frame_ancestors_rejects_directive_injection(monkeypatch, caplog):
    from api.helpers import _build_csp_enforced_policy

    monkeypatch.setenv(
        "HERMES_WEBUI_CSP_FRAME_ANCESTORS",
        "http://localhost:3000; script-src *",
    )
    policy = _build_csp_enforced_policy()
    assert "script-src *" not in policy
    assert "frame-ancestors 'none'; " in policy  # falls back to safe default
    assert "Ignoring invalid HERMES_WEBUI_CSP_FRAME_ANCESTORS" in caplog.text


def test_frame_ancestors_rejects_paths(monkeypatch):
    from api.helpers import _build_csp_enforced_policy

    monkeypatch.setenv(
        "HERMES_WEBUI_CSP_FRAME_ANCESTORS", "http://localhost:3000/embed"
    )
    policy = _build_csp_enforced_policy()
    assert "frame-ancestors 'none'; " in policy


def test_frame_ancestors_independent_of_frame_src(monkeypatch):
    from api.helpers import _build_csp_enforced_policy

    monkeypatch.setenv("HERMES_WEBUI_CSP_FRAME_ANCESTORS", "http://localhost:3000")
    monkeypatch.delenv("HERMES_WEBUI_CSP_FRAME_EXTRA", raising=False)
    policy = _build_csp_enforced_policy()
    # frame-ancestors widened ...
    assert "frame-ancestors 'self' http://localhost:3000; " in policy
    # ... but frame-src (what THIS page may embed) stays same-origin only.
    assert "frame-src 'self'; " in policy
