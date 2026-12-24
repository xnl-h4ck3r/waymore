"""How the options behave."""

import json
import re
from urllib.parse import parse_qsl, urlsplit

import pytest
from conftest import FakeResponse


def links(*urls):
    """Respond to a request to any source with links"""

    def respond(url):
        if "alienvault" in url:
            entries = [{"url": link, "httpcode": 200} for link in urls]
            return FakeResponse(json.dumps({"full_size": len(urls), "url_list": entries}))
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io/api" in url:
            results = [
                {"page": {"url": link, "status": "200"}, "sort": [n, "x"], "_id": f"id{n}"}
                for n, link in enumerate(urls)
            ]
            return FakeResponse(json.dumps({"total": len(results), "results": results}))
        if "virustotal" in url:
            return FakeResponse(json.dumps({"detected_urls": [{"url": link} for link in urls]}))
        if "ghostarchive.org/search" in url:
            return FakeResponse(
                "".join(f'<a href="/archive/{n}">{link}</a>' for n, link in enumerate(urls))
            )
        return FakeResponse("<html></html>")

    return respond


@pytest.mark.parametrize("source", ["otx", "urlscan", "virustotal", "ghostarchive"])
@pytest.mark.parametrize("extra", [(), ("-f",)])
def test_no_subs(waymore, source, extra):
    waymore.respond(links("https://one.com/a", "https://www.one.com/b", "https://dev.one.com/c"))
    config = waymore.config(VIRUSTOTAL_API_KEY="key")
    args = ("-i", "one.com", "-mode", "U", "--providers", source, *extra)

    output, _ = waymore.run(*args, "-n", config=config)
    assert sorted(output.split()) == ["https://one.com/a", "https://www.one.com/b"]


def test_timeout_is_used_for_every_download(waymore):
    def respond(url):
        if "cdx/search/cdx" in url:
            return FakeResponse("20200101000000 https://one.com/a text/html 200 X")
        return links("https://one.com/a")(url)

    waymore.respond(respond)
    providers = "wayback,urlscan,ghostarchive"
    waymore.run("-i", "one.com", "-mode", "R", "--providers", providers, "-t", "7")

    downloads = [url for url in waymore.requested if re.search("/web/|/dom/|[.]warc$", url)]
    assert len(downloads) == 3
    assert {waymore.options[url]["timeout"] for url in downloads} == {7}


@pytest.mark.parametrize("limit, expected", [(2, "ab"), (-2, "de"), (0, "abcde")])
@pytest.mark.parametrize("source", ["urlscan", "ghostarchive"])
def test_limit(waymore, source, limit, expected):
    waymore.respond(links(*(f"https://one.com/{page}" for page in "abcde")))
    waymore.run("-i", "one.com", "-mode", "R", "--providers", source, "-l", str(limit), "-p", "1")

    ids = [re.search(r"/dom/id(\d)|/chimurai4/(\d)", url) for url in waymore.requested]
    # GhostArchive always uses more than one thread, so they may not be requested in order
    assert "".join(sorted("abcde"[int(found[1] or found[2])] for found in ids if found)) == expected


def test_negative_limit_gets_the_last_urlscan_page(waymore):
    def respond(url):
        page = 4 if "search_after" not in url else int(url[-1]) - 1
        if "urlscan.io/api" not in url:
            return FakeResponse("<html></html>")
        result = {"page": {"url": f"https://one.com/{page}"}, "sort": [1, page], "_id": f"id{page}"}
        return FakeResponse(json.dumps({"total": 4, "results": [result] if page else []}))

    waymore.respond(respond)
    waymore.run("-i", "one.com", "-mode", "R", "--providers", "urlscan", "-l", "-1")

    assert [url for url in waymore.requested if "/dom/" in url] == ["https://urlscan.io/dom/id1"]


@pytest.mark.parametrize("limit, expected", [("2", 2), ("0", 5)])
def test_limit_requests_for_ghostarchive(waymore, limit, expected):
    def respond(url):
        page = int(url.split("page=")[1])
        return FakeResponse(
            f'<a href="/archive/{page}">https://one.com/{page}</a>'
            + ("Next Page" if page < 4 else "")
        )

    waymore.respond(respond)
    waymore.run("-i", "one.com", "-mode", "U", "--providers", "ghostarchive", "-lr", limit)

    assert len(waymore.requested) == expected


@pytest.mark.parametrize("source", ["otx", "virustotal", "commoncrawl"])
@pytest.mark.parametrize(
    "dates, expected",
    [
        (("-to", "2020"), ["2019-12-31", "2020-06-15"]),
        (("-to", "202006"), ["2019-12-31", "2020-06-15"]),
        (("-to", "20200614"), ["2019-12-31"]),
        (("-from", "2020"), ["2020-06-15", "2021-01-01"]),
        (("-from", "2020", "-to", "2020"), ["2020-06-15"]),
    ],
)
def test_date_range(waymore, source, dates, expected):
    days = ["2019-12-31", "2020-06-15", "2021-01-01"]

    def respond(url):
        if "alienvault" in url:
            entries = [
                {"url": f"https://one.com/{day}", "httpcode": 200, "date": f"{day}T10:00:00.5"}
                for day in days
            ]
            return FakeResponse(json.dumps({"full_size": 3, "url_list": entries}))
        if "virustotal" in url:
            entries = [
                {"url": f"https://one.com/{day}", "scan_date": f"{day} 10:00:00"} for day in days
            ]
            return FakeResponse(json.dumps({"detected_urls": entries}))
        entries = [
            {"url": f"https://one.com/{day}", "timestamp": day.replace("-", "") + "100000"}
            for day in days
        ]
        return FakeResponse("\n".join(json.dumps(entry) for entry in entries))

    waymore.respond(respond)
    waymore.module.getCommonCrawlIndexes = lambda: {"https://index.commoncrawl.org/index"}
    config = waymore.config(VIRUSTOTAL_API_KEY="key")
    args = ("-i", "one.com", "-mode", "U", "--providers", source, *dates)
    output, _ = waymore.run(*args, config=config)

    assert sorted(url.rsplit("/", 1)[1] for url in output.split()) == expected


@pytest.mark.parametrize(
    "to_date, expected",
    [("2021", "2021-12-31"), ("202002", "2020-02-29"), ("2021020312", "2021-02-03")],
)
def test_urlscan_date_range(waymore, to_date, expected):
    args = ("-i", "one.com", "-mode", "U", "--providers", "urlscan", "-from", "2019")
    waymore.run(*args, "-to", to_date)

    assert f"date:[2019-01-01%20TO%20{expected}]" in waymore.requested[0]


@pytest.mark.parametrize("mode, source", [("U", "wayback"), ("R", "wayback"), ("U", "commoncrawl")])
def test_special_characters_in_api_filters(waymore, mode, source):
    waymore.module.getCommonCrawlIndexes = lambda: {"https://index.commoncrawl.org/index"}
    keywords = r"a&b=c\+d|%20|#"
    args = ("-mode", mode, "--providers", source, "-mt", "application/ld+json", "-ko", keywords)
    waymore.run("-i", "one.com", *args)

    # Decode the request in the same way as a server does
    query = parse_qsl(urlsplit(waymore.requested[0]).query)
    mime, _, original = (value.split(":", 1)[1] for key, value in query if key == "filter")
    assert re.fullmatch(mime, "application/ld+json")
    assert not re.fullmatch(mime, "application/json")
    assert original == f".*({keywords}).*"


def test_source_ip_is_used_with_a_proxy(waymore):
    adapter = waymore.module.SourceAddressAdapter(source_ip="127.0.0.1")
    pool = adapter.proxy_manager_for("http://proxy:8080").connection_from_url("https://one.com")

    assert pool.conn_kw["source_address"] == ("127.0.0.1", 0)


def test_filter_arguments_are_used_if_the_config_file_is_invalid(waymore):
    config = waymore.home / "invalid.yml"
    config.write_text("FILTER_CODE: [")
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback")

    _, errors = waymore.run(*args, "-mc", "500", "-mt", "text/html", config=str(config))
    assert "formatting error" in errors
    assert "filter=mimetype:text/html" in waymore.requested[-1]
    assert "filter=statuscode:500" in waymore.requested[-1]

    waymore.run(*args, "-fc", "301", "-ft", "text/css", config=str(config))
    assert "filter=!mimetype:warc/revisit|text/css&" in waymore.requested[-1]
    assert "filter=!statuscode:301&" in waymore.requested[-1]
