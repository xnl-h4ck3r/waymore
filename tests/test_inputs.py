"""How inputs are read and searched for."""

import json
import re

import pytest
from conftest import FakeResponse


def test_subdomains_are_searched_after_an_input_with_a_path(waymore):
    inputs = waymore.input_file("one.com/some/path", "two.com")
    waymore.run("-i", inputs, "-mode", "U", "--providers", "wayback")

    assert waymore.wayback_searches() == ["*.two.com/*", "one.com/some/path*"]


def test_stdin_is_not_read_if_an_input_is_passed(waymore):
    waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback", stdin="two.com\n")

    assert waymore.wayback_searches() == ["*.one.com/*"]


def test_stdin_is_read_if_no_input_is_passed(waymore):
    waymore.run("-mode", "U", "--providers", "wayback", stdin="one.com\ntwo.com\n")

    assert waymore.wayback_searches() == ["*.one.com/*", "*.two.com/*"]


def test_blank_and_invalid_lines_are_skipped(waymore):
    inputs = waymore.input_file("one.com", "", "  ", "a" * 70 + ".com", "two.com")
    _, errors = waymore.run("-i", inputs, "-mode", "U", "--providers", "wayback")

    assert waymore.wayback_searches() == ["*.one.com/*", "*.two.com/*"]
    assert 'Skipping "aaaa' in errors


def test_error_is_shown_if_the_input_is_blank(waymore):
    waymore.respond(lambda url: FakeResponse())
    _, errors = waymore.run("-mode", "U", "--providers", "wayback", stdin="\n")

    assert waymore.requested == []
    assert "no domain or URL" in errors


def respond_with(host):
    """Respond to a request to any source with a link for the host, and a link for another host"""
    links = [f"http://{host}/page", "http://other.com/page"]

    def respond(url):
        if "alienvault" in url:
            entries = [{"url": link, "httpcode": 200} for link in links]
            return FakeResponse(json.dumps({"full_size": 2, "url_list": entries}))
        if "showNumPages" in url:
            return FakeResponse("1")
        if "cdx/search/cdx" in url:
            return FakeResponse("\n".join(f"2020 {link} text/html 200 X" for link in links))
        if "search_after" in url:
            return FakeResponse('{"results": []}')
        if "urlscan.io" in url:
            results = [{"page": {"url": link}, "sort": [1, "x"], "_id": "1"} for link in links]
            return FakeResponse(json.dumps({"total": 2, "results": results}))
        return FakeResponse("".join(f'<a href="/archive/1">{link}</a>' for link in links))

    return respond


@pytest.mark.parametrize("source", ["wayback", "urlscan", "otx", "ghostarchive"])
@pytest.mark.parametrize(
    "value, host, searched",
    [
        ("192.0.2.10", "192.0.2.10", "192.0.2.10"),
        ("президент.рф", "xn--d1abbgf6aiiy.xn--p1ai", "xn--d1abbgf6aiiy.xn--p1ai"),
        ("тест.one.com", "xn--e1aybc.one.com", "xn--e1aybc.one.com"),
        ("one.co.uk", "dev.one.co.uk", "one.co.uk"),
        (".mil", "www.army.mil", "mil"),
    ],
)
def test_types_of_host(waymore, source, value, host, searched):
    waymore.respond(respond_with(host))
    output, _ = waymore.run("-i", value, "-mode", "U", "--providers", source)

    # AlienVault needs a full domain, so isn't used for a TLD
    if source == "otx" and value == ".mil":
        assert waymore.requested == []
    else:
        assert output.split() == [f"http://{host}/page"]
        assert re.search(rf"[/=:.*]{re.escape(searched)}[/&%]", waymore.requested[0])


def test_alienvault_indicator_types(waymore):
    for value in ("192.0.2.10", "one.com", "dev.one.com"):
        waymore.run("-i", value, "-mode", "U", "--providers", "otx")

    types = [url.split("indicators/")[1].split("/url_list")[0] for url in waymore.requested]
    assert types == ["IPv4/192.0.2.10", "domain/one.com", "hostname/dev.one.com"]


@pytest.mark.parametrize(
    "path, expected",
    [
        ("A B", "A%20B"),
        ("A%20B", "A%20B"),
        ("A%2FB", "A%2FB"),
        ("100%", "100%25"),
        ("a+b", "a%2Bb"),
    ],
)
def test_encoded_input_is_not_encoded_again(waymore, path, expected):
    waymore.run("-i", f"one.com/{path}/", "-mode", "U", "--providers", "wayback,ghostarchive")

    assert waymore.wayback_searches() == [f"one.com/{expected}/*"]
    assert [url for url in waymore.requested if f"term=.one.com/{expected}/&" in url]


def test_input_file_can_have_a_byte_order_mark(waymore):
    path = waymore.home / "input.txt"
    path.write_bytes("тест.com\none.com\n".encode("utf-8-sig"))
    waymore.run("-i", str(path), "-mode", "U", "--providers", "wayback")

    assert waymore.wayback_searches() == ["*.one.com/*", "*.xn--e1aybc.com/*"]
