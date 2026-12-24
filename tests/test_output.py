"""The URL output file, and messages."""

import io
import sys

import pytest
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
    # Ignore the message about the config file, because the path includes the name of this test
    messages = [line for line in (output + errors).splitlines() if "config.yml" not in line]
    assert "secret" not in "".join(messages)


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


NOTIFICATIONS = {
    "WEBHOOK_DISCORD": "https://discord.com/api/webhooks/1/discord-secret",
    "TELEGRAM_BOT_TOKEN": "telegram-secret",
    "TELEGRAM_CHAT_ID": "1",
}


@pytest.mark.parametrize("arg, service", [("-nd", "Discord"), ("-nt", "Telegram")])
def test_failed_notifications_are_reported(waymore, arg, service):
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback", arg)
    config = waymore.config(**NOTIFICATIONS)

    _, errors = waymore.run(*args, config=config)
    assert "Failed to send notification" not in errors

    waymore.respond(lambda url: FakeResponse('{"message": "Unknown Webhook"}', status=404))
    _, errors = waymore.run(*args, config=config)
    assert f"Failed to send notification to {service} - 404" in errors
    assert "Unknown Webhook" in errors
    assert "-secret" not in errors


@pytest.mark.parametrize("arg, text", [("-nd", "content"), ("-nt", "text")])
def test_notifications_are_sent_if_the_input_is_piped(waymore, arg, text):
    args = ("-mode", "U", "--providers", "wayback", arg)
    waymore.run(*args, stdin="one.com\n", config=waymore.config(**NOTIFICATIONS))

    message = waymore.options[waymore.requested[-1]]["json"][text]
    assert message == "waymore has finished for `-i <stdin> -mode U` ! 🤘"


def test_home_directory_can_be_used_in_the_default_output_directory(waymore):
    (waymore.home / "out").mkdir()
    waymore.respond(lambda url: FakeResponse("2020 https://one.com/a text/html 200 X"))
    config = waymore.config(DEFAULT_OUTPUT_DIR="~/out")
    _, errors = waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback", config=config)

    assert "not a valid directory" not in errors
    links = waymore.home / "out" / "results" / "one.com" / "waymore.txt"
    assert links.read_text().split() == ["https://one.com/a"]


def test_message_is_shown_if_the_default_config_is_created(waymore):
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback")
    message = "Config file not found - created default config at"

    assert message in waymore.run(*args)[1]
    assert len(list(waymore.home.rglob("waymore/config.yml"))) == 1
    assert message not in waymore.run(*args)[1]


@pytest.fixture
def windows(waymore):
    """Use the default encoding of Windows for any file that is opened without one"""

    def open_file(file, mode="r", encoding=None, **kwargs):
        if encoding is None and "b" not in mode:
            encoding = "cp1252"
        return open(file, mode, encoding=encoding, **kwargs)

    waymore.module.open = open_file
    return waymore


def test_links_with_any_characters_are_saved_on_windows(windows):
    new = ["https://one.com/тест", "https://one.com/テスト", "https://one.com/a"]
    windows.respond(lambda url: FakeResponse("\n".join(f"2020 {link} x 200 X" for link in new)))
    links = windows.home / "links.txt"
    # This was saved by an older version, so isn't UTF-8
    links.write_bytes("https://one.com/café\n".encode("cp1252"))
    args = ("-i", "one.com", "-mode", "U", "--providers", "wayback", "-oU", str(links), "-nlf")

    windows.run(*args)
    assert sorted(links.read_text("utf-8").split()) == sorted([*new, "https://one.com/café"])
    assert sorted((windows.home / "links.txt.new").read_text("utf-8").split()) == sorted(new)

    # They are still the same when added to again
    windows.run(*args)
    assert sorted(links.read_text("utf-8").split()) == sorted([*new, "https://one.com/café"])


def test_existing_links_are_kept_if_they_are_not_valid_utf8(waymore):
    links = waymore.home / "links.txt"
    links.write_bytes(b"https://one.com/\xff\xfe\n")
    waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback", "-oU", str(links))

    assert links.read_bytes() == b"https://one.com/\xff\xfe\n"


def test_piped_output_uses_utf8(waymore, monkeypatch):
    stdout = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stdout)
    waymore.module.ensureUTF8Output()
    stdout.write("https://one.com/тест")
    stdout.flush()

    assert stdout.buffer.getvalue().decode("utf-8") == "https://one.com/тест"
