"""Getting links from the different sources."""

import json

import requests
from conftest import FakeResponse


def urlscan_page(url):
    result = {
        "page": {"url": url, "status": "200", "mimeType": "text/html"},
        "task": {},
        "sort": [1, "x"],
        "_id": "id1",
    }
    return FakeResponse(json.dumps({"total": 1, "results": [result]}))


def test_urlscan_stops_if_the_next_page_fails(waymore):
    failures = []

    def respond(url):
        if "search_after" not in url:
            return urlscan_page("https://one.com/page")
        failures.append(url)
        if len(failures) > 5:
            waymore.module.stopSourceURLScan = True  # Don't let the test run forever
        raise requests.ConnectionError("Network is unreachable")

    waymore.respond(respond)
    output, errors = waymore.run("-i", "one.com", "-mode", "U", "--providers", "urlscan")

    assert len(failures) == 1
    assert "Network is unreachable" in errors
    assert output.split() == ["https://one.com/page"]
