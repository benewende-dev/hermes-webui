"""Version-compat for looking up a tool entry across agent-runtime builds.

The WebUI streaming turn path wraps the ``cronjob`` tool so cron calls run
under the streaming profile. It must fetch the tool's ToolEntry from whatever
hermes-agent build is installed. Newer builds expose
``ToolRegistry.get_entry(name)``; older installed runtimes (e.g. the one under
~/.hermes/hermes-agent) only keep the private ``_tools`` dict. Assuming the
newer method exists raises AttributeError on the main streaming path and aborts
every chat, so ``_registry_entry`` must fall back gracefully.
"""

from __future__ import annotations

from api.streaming import _registry_entry


class _Entry:
    def __init__(self, name):
        self.name = name


def test_prefers_get_entry_when_present():
    sentinel = _Entry("cronjob")

    class NewRegistry:
        def get_entry(self, name):
            return sentinel if name == "cronjob" else None

    assert _registry_entry(NewRegistry(), "cronjob") is sentinel
    assert _registry_entry(NewRegistry(), "missing") is None


def test_falls_back_to_tools_dict_on_older_runtime():
    sentinel = _Entry("cronjob")

    class OldRegistry:
        def __init__(self):
            self._tools = {"cronjob": sentinel}

    assert _registry_entry(OldRegistry(), "cronjob") is sentinel
    assert _registry_entry(OldRegistry(), "missing") is None


def test_returns_none_when_registry_exposes_neither():
    class BareRegistry:
        pass

    assert _registry_entry(BareRegistry(), "cronjob") is None
