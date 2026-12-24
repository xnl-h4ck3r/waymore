"""The URL output file, and messages."""

import requests
from conftest import FakeResponse


def test_secrets_are_hidden_in_error_messages(waymore):
    def respond(url):
        path = url.split("/", 3)[3]
        raise requests.ConnectionError(f"Max retries exceeded with url: /{path}")

    waymore.respond(respond)
    config = waymore.config(
        VIRUSTOTAL_API_KEY="secret-vt-key",
        TELEGRAM_BOT_TOKEN="123456:secret-token",
        TELEGRAM_CHAT_ID="1",
        WEBHOOK_DISCORD="https://discord.com/api/webhooks/1/secret-webhook",
    )
    args = ("-i", "one.com", "-mode", "U", "--providers", "virustotal", "-nd", "-nt")
    output, errors = waymore.run(*args, config=config)

    assert errors.count("Max retries exceeded") == 3
    assert "secret" not in output + errors


def wayback_links(*links):
    def respond(url):
        if "showNumPages" in url:
            return FakeResponse("1")
        return FakeResponse("\n".join(f"1 {link} text/html 200 X" for link in links))

    return respond


def test_regex_after_keeps_links_already_in_the_file(waymore):
    waymore.respond(wayback_links("https://one.com/new.js", "https://one.com/new"))
    urls = waymore.home / "urls.txt"
    urls.write_text("https://one.com/old\nhttps://one.com/old.js\n")
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback", "-oU", str(urls))
    output, _ = waymore.run(*args, "-ra", r"\.js$")

    matching = {"https://one.com/new.js", "https://one.com/old.js"}
    assert set(urls.read_text().split()) == matching | {"https://one.com/old"}
    assert set(output.split()) == matching


def test_error_is_shown_if_the_output_file_cannot_be_opened(waymore):
    waymore.respond(wayback_links("https://one.com/page"))
    directory = waymore.home / "directory"
    directory.mkdir()
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback", "-oU", str(directory))
    output, errors = waymore.run(*args)

    assert f"Unable to write links to {directory}" in errors
    assert output.split() == ["https://one.com/page"]
