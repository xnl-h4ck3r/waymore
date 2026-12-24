"""The URL output file, and messages."""

import requests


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
