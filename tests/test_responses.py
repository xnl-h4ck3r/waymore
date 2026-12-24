"""Downloading archived responses."""

import json

from conftest import FakeResponse


def urlscan_results(*urls):
    results = [
        {
            "page": {"url": url, "status": "200", "mimeType": "text/html"},
            "task": {},
            "sort": [number, "x"],
            "_id": f"id{number}",
        }
        for number, url in enumerate(urls)
    ]
    return FakeResponse(json.dumps({"total": len(results), "results": results}))


def test_responses_are_not_repeated_for_the_next_input(waymore):
    def respond(url):
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io/api" in url:
            domain = url.split("domain:")[1].split("&")[0]
            return urlscan_results(f"https://{domain}/page")
        if "ghostarchive.org/search" in url:
            domain = url.split("term=.")[1].split("&")[0]
            return FakeResponse(f'<a href="/archive/{domain}">https://{domain}/page</a>')
        return FakeResponse("<html></html>")

    waymore.respond(respond)
    inputs = waymore.input_file("one.com", "two.com")
    waymore.run("-i", inputs, "-mode", "R", "--providers", "urlscan,ghostarchive")

    assert len([url for url in waymore.requested if "urlscan.io/dom/" in url]) == 2
    assert len([url for url in waymore.requested if url.endswith(".warc")]) == 2
