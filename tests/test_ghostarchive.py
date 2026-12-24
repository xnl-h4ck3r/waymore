from types import SimpleNamespace

from waymore import waymore


def test_ghostarchive_accepts_percent_encoded_input_path(monkeypatch):
    """A space in an input path must match GhostArchive's percent-encoded URL."""
    monkeypatch.setattr(
        waymore,
        "args",
        SimpleNamespace(
            filter_responses_only=True,
            no_subs=False,
            keywords_only=False,
            mode="B",
            limit=0,
            stream=False,
            verbose=False,
        ),
        raising=False,
    )
    monkeypatch.setattr(waymore, "argsInput", "target.example.com/Books/Zardoz RPG/")
    monkeypatch.setattr(waymore, "argsInputHostname", "target.example.com")
    monkeypatch.setattr(waymore, "inputIsDomainANDPath", True)
    monkeypatch.setattr(waymore, "linksFoundGhostArchive", set())
    monkeypatch.setattr(waymore, "ghostArchiveRequestLinks", {})

    waymore.processGhostArchiveUrl(
        "https://target.example.com/Books/Zardoz%20RPG/manual.pdf",
        "/archive/abc123",
    )

    assert set(waymore.ghostArchiveRequestLinks) == {
        (
            "https://target.example.com/Books/Zardoz%20RPG/manual.pdf",
            "https://ghostarchive.org/archive/abc123",
        )
    }
