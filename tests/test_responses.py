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


def saved_responses(waymore):
    directory = waymore.home / ".config/waymore/results/one.com"
    return [
        path.read_text(encoding="utf-8")
        for path in directory.iterdir()
        if path.name != "waymore_index.txt"
    ]


def test_wayback_errors_are_not_saved_as_responses(waymore):
    def respond(url):
        if "cdx/search/cdx" in url:
            return FakeResponse(
                "20200101000000 http://one.com/limited text/html 200 X\n"
                "20200101000000 http://one.com/archived text/html 500 X\n"
            )
        if url.endswith("/limited"):
            return FakeResponse("429 Too Many Requests", status=429)
        archived = {"memento-datetime": "Wed, 01 Jan 2020 00:00:00 GMT"}
        return FakeResponse("A page that returned a 500", status=500, headers=archived)

    waymore.respond(respond)
    waymore.run("-i", "one.com", "-mode", "R", "--providers", "wayback")

    assert saved_responses(waymore) == ["A page that returned a 500"]
    assert (waymore.module.successCount, waymore.module.failureCount) == (1, 1)


def test_urlscan_api_key_is_sent_when_downloading_responses(waymore):
    def respond(url):
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io/api" in url:
            return urlscan_results("https://one.com/page")
        return FakeResponse("<html></html>")

    waymore.respond(respond)
    config = waymore.config(URLSCAN_API_KEY="urlscan-key")
    waymore.run("-i", "one.com", "-mode", "R", "--providers", "urlscan", config=config)

    assert waymore.headers["https://urlscan.io/dom/id0"]["API-Key"] == "urlscan-key"


def test_urlscan_errors_are_not_saved_as_responses(waymore):
    def respond(url):
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io/api" in url:
            return urlscan_results("https://one.com/ok", "https://one.com/denied")
        if url.endswith("id1"):
            return FakeResponse('{"warning": "You\'re not logged in!"}', status=403)
        return FakeResponse("<html>ok</html>")

    waymore.respond(respond)
    waymore.run("-i", "one.com", "-mode", "R", "--providers", "urlscan")

    assert saved_responses(waymore) == ["<html>ok</html>"]
    assert (waymore.module.successCount, waymore.module.failureCount) == (1, 1)
