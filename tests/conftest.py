import pytest

from app import api


@pytest.fixture(autouse=True)
def disable_live_link_inspection(monkeypatch):
    monkeypatch.setattr(api, "configured_link_inspector", lambda _client: None)


@pytest.fixture(autouse=True)
def isolate_feedback_db(monkeypatch, tmp_path):
    monkeypatch.setenv("FEEDBACK_DB_PATH", str(tmp_path / "feedback.sqlite3"))
