"""Fixtures that run the real waymore code with the network replaced by a fake session."""

import importlib.util
import io
import re
import sys

import pytest
import tldextract
from requests.structures import CaseInsensitiveDict

DEFAULT_CONFIG = {
    "FILTER_CODE": "404,301,302",
    "FILTER_MIME": "text/css,image/svg+xml",
    "FILTER_URL": ".css,.jpg",
    "FILTER_KEYWORDS": "admin",
    "CONTINUE_RESPONSES_IF_PIPED": "True",
}


class FakeResponse:
    def __init__(self, body="", status=200, headers=None):
        self.content = body.encode("utf-8") if isinstance(body, str) else body
        self.status_code = status
        self.headers = CaseInsensitiveDict({"Content-Type": "text/html", **(headers or {})})

    @property
    def text(self):
        return self.content.decode("utf-8", errors="replace")

    def iter_lines(self):
        return iter(self.content.splitlines())

    def close(self):
        pass


class OrderedInputs(dict):
    """Replaces the inputValues set, so that inputs are processed in the order given."""

    def add(self, value):
        self[value] = True


class WaymoreRunner:
    def __init__(self, module, home, monkeypatch, capsys):
        self.module = module
        self.home = home
        self.requested = []  # Every URL requested, apart from the check for the latest version
        self.headers = {}  # The headers sent for each URL
        self.options = {}  # All arguments passed for each URL, e.g. timeout
        self._monkeypatch = monkeypatch
        self._capsys = capsys
        self.respond(lambda url: FakeResponse())

    def respond(self, handler):
        """Set the function that is passed each requested URL and returns a FakeResponse"""
        runner = self

        class FakeSession:
            def mount(self, *args):
                pass

            def close(self):
                pass

            def get(self, url, **kwargs):
                if "raw.githubusercontent.com" in url:
                    return FakeResponse()
                runner.requested.append(url)
                runner.headers[url] = kwargs.get("headers", {})
                runner.options[url] = kwargs
                return handler(url)

            def post(self, url, **kwargs):
                return self.get(url, **kwargs)

        self._monkeypatch.setattr(self.module, "TimeoutSession", FakeSession)

    def config(self, **values):
        """Write a config file and return the path. Pass a value of "" to leave a key blank"""
        path = self.home / "test_config.yml"
        lines = [f"{key}: {value}" for key, value in {**DEFAULT_CONFIG, **values}.items()]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    def input_file(self, *lines):
        path = self.home / "input.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    def run(self, *args, stdin="", config=None):
        """Run waymore with the arguments passed, and return what was written to stdout and stderr"""
        argv = ["waymore", "-c", config or self.config(), *args]
        self._monkeypatch.setattr(sys, "argv", argv)
        self._monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        self.module.inputValues = OrderedInputs()
        self.module.stopProgram = None
        self._capsys.readouterr()
        try:
            self.module.main()
        except SystemExit:
            pass
        output = self._capsys.readouterr()
        return tuple(re.sub(r"\x1b\[[0-9;]*m", "", text) for text in (output.out, output.err))

    def wayback_searches(self):
        """The distinct domains/URLs that were searched for on the Wayback Machine"""
        searches = [url for url in self.requested if "cdx/search/cdx?url=" in url]
        return sorted({url.split("?url=")[1].split("&")[0] for url in searches})


@pytest.fixture
def waymore(tmp_path, monkeypatch, capsys):
    # Don't use the real config or results directories
    for name in ("HOME", "USERPROFILE", "APPDATA"):
        monkeypatch.setenv(name, str(tmp_path))

    # Use the suffix list that comes with tldextract instead of downloading the latest
    extract = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    monkeypatch.setattr(tldextract, "extract", extract)

    # Load a new copy of the module for each test because it keeps its state in global variables
    spec = importlib.util.find_spec("waymore.waymore")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.signal = lambda *args: None  # Leave pytest's Ctrl-C handler alone
    module.__file__ = str(tmp_path / "waymore.py")  # collinfo.json is saved in the same directory

    return WaymoreRunner(module, tmp_path, monkeypatch, capsys)
