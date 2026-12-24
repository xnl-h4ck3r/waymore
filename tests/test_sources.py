"""Getting links from the different sources."""

import json

import pytest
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


@pytest.mark.parametrize("key", ["FILTER_URL", "FILTER_CODE", "FILTER_MIME"])
@pytest.mark.parametrize("value", ["", '"gif,"'])
def test_blank_filters_do_not_exclude_everything(waymore, key, value):
    def respond(url):
        if "alienvault" in url:
            entry = {"url": "https://one.com/alienvault", "httpcode": 200}
            return FakeResponse(json.dumps({"full_size": 1, "url_list": [entry]}))
        if "showNumPages" in url:
            return FakeResponse("1")
        if "cdx/search/cdx" in url:
            return FakeResponse("20200101000000 https://one.com/wayback text/html 200 X")
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io" in url:
            return urlscan_page("https://one.com/urlscan")
        if "virustotal" in url:
            return FakeResponse(json.dumps({"detected_urls": [{"url": "https://one.com/vt"}]}))
        return FakeResponse('<a href="/archive/A">https://one.com/ghostarchive</a>')

    waymore.respond(respond)
    config = waymore.config(VIRUSTOTAL_API_KEY="key", **{key: value})
    providers = "wayback,urlscan,otx,virustotal,ghostarchive"
    output, _ = waymore.run("-i", "one.com", "-mode", "U", "--providers", providers, config=config)

    found = {url.rsplit("/", 1)[1] for url in output.split()}
    assert found == {"wayback", "urlscan", "alienvault", "vt", "ghostarchive"}


@pytest.mark.parametrize("mode", ["U", "R"])
def test_blank_filters_are_left_out_of_api_requests(waymore, mode):
    waymore.module.getCommonCrawlIndexes = lambda: {"https://index.commoncrawl.org/index"}
    config = waymore.config(FILTER_CODE="", FILTER_MIME="")
    waymore.run("-i", "one.com", "-mode", mode, "--providers", "wayback,commoncrawl", config=config)

    filters = {part for url in waymore.requested for part in url.split("&") if "filter=" in part}
    expected = {"filter=!mimetype:warc/revisit"}
    if mode == "U":
        expected.add("filter=!~mime:(warc/revisit)")
    assert filters == expected


@pytest.mark.parametrize("value", [".css,.jpg", ".css, .jpg"])
def test_filters_still_exclude_links(waymore, value):
    def respond(url):
        if "showNumPages" in url:
            return FakeResponse("1")
        return FakeResponse(
            "1 https://one.com/a.css text/css 200 X\n1 https://one.com/B.JPG x 200 X\n1 https://one.com/c x 200 X"
        )

    waymore.respond(respond)
    config = waymore.config(FILTER_URL=value)
    output, _ = waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback", config=config)

    assert output.split() == ["https://one.com/c"]


def test_invalid_common_crawl_index_is_not_cached(waymore):
    index = "<html>Temporary error</html>"

    def respond(url):
        if "collinfo.json" in url:
            return FakeResponse(index)
        return FakeResponse('{"timestamp": "2020", "url": "https://one.com/page", "mime": "x"}')

    waymore.respond(respond)
    args = ("-i", "one.com", "-mode", "U", "--providers", "commoncrawl", "-ow")
    output, errors = waymore.run(*args)
    assert output == ""
    assert "did not return a valid indexes file" in errors

    # It works on the next run, even if the invalid file had been saved by an earlier version
    (waymore.home / "collinfo.json").write_text(index)
    index = '[{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2020-24-index"}]'
    output, _ = waymore.run(*args)
    assert output.split() == ["https://one.com/page"]
    assert (waymore.home / "collinfo.json").read_text() == index


@pytest.mark.parametrize("path", ["Zardoz RPG", "Zardoz%20RPG"])
def test_urlscan_matches_an_encoded_path(waymore, path):
    def respond(url):
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        return urlscan_page("https://one.com/Books/Zardoz%20RPG/manual.pdf")

    waymore.respond(respond)
    args = ("-mode", "U", "--providers", "urlscan")
    output, _ = waymore.run("-i", f"one.com/Books/{path}/", *args)

    assert output.split() == ["https://one.com/Books/Zardoz%20RPG/manual.pdf"]


def test_ghostarchive_links_are_unescaped(waymore):
    page = '<a href="/archive/A">https://one.com/a?x=1&amp;y=2</a>'
    waymore.respond(lambda url: FakeResponse(page))
    output, _ = waymore.run("-i", "one.com", "-mode", "U", "--providers", "ghostarchive")

    assert output.split() == ["https://one.com/a?x=1&y=2"]


@pytest.mark.parametrize(
    "error, message",
    [
        ("Read timed out.", "(archive.org): Read timed out."),
        ("ALERT ACCESS DENIED", "Access Denied. Are you able"),
        ("[Errno 111] Connection refused", "Connection Refused. Are you able"),
    ],
)
def test_wayback_connection_errors(waymore, error, message):
    def respond(url):
        raise requests.exceptions.ReadTimeout(error)

    waymore.respond(respond)
    _, errors = waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback")

    assert errors.count("Unable to get links") == 1
    assert message in errors


def test_wayback_error_responses_are_explained(waymore):
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback")

    waymore.respond(lambda url: FakeResponse("<html></html>", status=504))
    _, errors = waymore.run(*args)
    assert "Gateway Timeout" in errors
    assert "-ko" not in errors
    _, errors = waymore.run(*args, "-ko", "admin")
    assert "caused by a complex -ko" in errors

    waymore.respond(lambda url: FakeResponse("RobotAccess: Blocked Site Error", status=403))
    _, errors = waymore.run(*args)
    assert "they block the target site" in errors


def test_common_crawl_links_are_kept_if_the_connection_drops(waymore):
    class DroppedResponse(FakeResponse):
        @property
        def text(self):
            raise requests.exceptions.ChunkedEncodingError("Connection broken")

        def iter_lines(self):
            for page in range(500):
                yield json.dumps({"url": f"https://one.com/{page}", "mime": "x"}).encode()
            raise requests.exceptions.ChunkedEncodingError("Connection broken")

    waymore.respond(lambda url: DroppedResponse())
    waymore.module.getCommonCrawlIndexes = lambda: {"https://index.commoncrawl.org/index"}
    output, errors = waymore.run("-i", "one.com", "-mode", "U", "--providers", "commoncrawl")

    assert len(output.split()) == 500
    assert "saved 500 links before the error" in errors


def test_common_crawl_only_shows_real_errors(waymore):
    waymore.module.getCommonCrawlIndexes = lambda: {"https://index.commoncrawl.org/index"}
    args = ("-i", "one.com", "-mode", "U", "--providers", "commoncrawl", "-v")

    waymore.respond(lambda url: FakeResponse('{"message": "No Captures found"}', status=404))
    assert "CommonCrawl - [" not in waymore.run(*args)[1]
    waymore.respond(lambda url: FakeResponse("error", status=500))
    assert "CommonCrawl - [ 500 ]" in waymore.run(*args)[1]
    waymore.respond(lambda url: FakeResponse(""))
    assert "gave an empty response" in waymore.run(*args)[1]


def test_alienvault_api_key_is_sent(waymore):
    entries = [{"url": f"https://one.com/{page}", "httpcode": 200} for page in range(3)]
    waymore.respond(lambda url: FakeResponse(json.dumps({"full_size": 900, "url_list": entries})))
    args = ("-i", "one.com", "-mode", "U", "--providers", "otx")

    output, _ = waymore.run(*args, config=waymore.config(ALIENVAULT_API_KEY="alienvault-key"))
    assert len(output.split()) == 3
    headers = [waymore.options[url]["headers"] for url in waymore.requested]
    assert [header.get("X-OTX-API-KEY") for header in headers] == ["alienvault-key"] * 3

    # The key is optional, in case it isn't needed in future
    waymore.requested.clear()
    waymore.run(*args, config=waymore.config(ALIENVAULT_API_KEY=""))
    assert waymore.requested
    assert all("X-OTX-API-KEY" not in waymore.options[url]["headers"] for url in waymore.requested)


@pytest.mark.parametrize(
    "key, message",
    [("", "there is no ALIENVAULT_API_KEY"), ("alienvault-key", "was not accepted")],
)
def test_alienvault_explains_that_an_api_key_is_needed(waymore, key, message):
    waymore.respond(lambda url: FakeResponse('{"detail": "Authentication required"}', status=403))
    config = waymore.config(ALIENVAULT_API_KEY=key)
    args = ("-i", "one.com", "-mode", "U", "--providers", "otx")
    _, errors = waymore.run(*args, config=config)

    assert "AlienVault - [ 403 ]" in errors
    assert message in errors
    assert "unexpected response" not in errors
    assert "alienvault-key" not in errors


def test_config_file_without_an_alienvault_api_key(waymore):
    config = waymore.home / "old.yml"
    config.write_text("FILTER_CODE: 404\n")
    entry = {"url": "https://one.com/a", "httpcode": 200}
    waymore.respond(lambda url: FakeResponse(json.dumps({"full_size": 1, "url_list": [entry]})))
    args = ("-i", "one.com", "-mode", "U", "--providers", "otx")
    output, _ = waymore.run(*args, config=str(config))

    assert output.split() == ["https://one.com/a"]
