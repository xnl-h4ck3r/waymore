"""Downloading archived responses."""

import json
import threading
import time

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


def test_continuing_a_previous_run_gets_every_response(waymore):
    pages = [f"page{number:03}" for number in range(400)]
    downloaded = []
    active = []
    lock = threading.Lock()

    def respond(url):
        if "cdx/search/cdx" in url:
            return FakeResponse(
                "\n".join(f"20200101000000 http://one.com/{page} text/html 200 X" for page in pages)
            )
        with lock:
            active.append(url)
            downloaded.append(url.rsplit("/", 1)[1])
            # Stop the first run part way through, while both threads are busy
            if first_run and len(downloaded) >= 60 and len(active) == 2:
                waymore.module.stopProgram = waymore.module.StopProgram.SIGINT
        time.sleep(0.001)
        with lock:
            active.remove(url)
        return FakeResponse("<html></html>")

    waymore.respond(respond)
    args = ("-i", "one.com", "-mode", "R", "--providers", "wayback", "-p", "2")

    first_run = True
    waymore.run(*args)
    assert len(downloaded) < len(pages)

    first_run = False
    _, errors = waymore.run(*args)
    assert "Starting from response" in errors
    assert set(downloaded) == set(pages)
