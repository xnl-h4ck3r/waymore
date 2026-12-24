"""How the options behave."""

import json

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
