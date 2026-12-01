import pytest

from app import api


@pytest.fixture(autouse=True)
def disable_live_link_inspection(monkeypatch):
    monkeypatch.setattr(api, "configured_link_inspector", lambda _client: None)
