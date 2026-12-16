import json
import smtplib
import subprocess
import urllib.error

import pytest

from netguard import notify
from netguard.detector import Alert, AlertKind
from netguard.notify import (
    DesktopNotifier,
    EmailNotifier,
    NotifyError,
    WebhookNotifier,
    alert_key,
    build_notification,
)
from netguard.risk import Severity

TELNET = Alert(Severity.CRITICAL, AlertKind.RISKY_SERVICE, "telnet open", "192.168.1.37", None, 23)
NEW = Alert(
    Severity.WARNING, AlertKind.NEW_DEVICE, "new device", "192.168.1.66", "3c:22:fb:00:00:66"
)
GONE = Alert(
    Severity.INFO, AlertKind.DEVICE_OFFLINE, "printer gone", "192.168.1.91", "b4:e2:5b:68:e1:7d"
)


class FakeNotifier:
    name = "fake"

    def __init__(self, fail=False):
        self.fail = fail
        self.sent = []

    def send(self, notification):
        if self.fail:
            raise NotifyError("fake failed")
        self.sent.append(notification)


def test_build_notification():
    note = build_notification([TELNET, NEW], "192.168.1.0/24")
    assert note.title == "NetGuard 192.168.1.0/24: 2 alerts: 1 critical, 1 warning"
    assert note.body == "[CRITICAL] telnet open\n[WARNING] new device"


def test_build_notification_lists_at_most_ten():
    note = build_notification([GONE] * 12, "net")
    assert note.body.count("[INFO]") == 10
    assert note.body.endswith("...and 2 more")


class TestNotify:
    def test_filters_by_severity(self):
        fake = FakeNotifier()
        sent, errors = notify.notify([fake], [TELNET, NEW, GONE], "net")
        assert sent == [TELNET, NEW]  # info is below the default "warning"
        assert errors == []
        assert fake.sent[0].alerts == [TELNET, NEW]

    def test_skips_already_sent(self):
        fake = FakeNotifier()
        sent, _ = notify.notify(
            [fake], [TELNET, NEW], "net", Severity.INFO, already_sent={alert_key(TELNET)}
        )
        assert sent == [NEW]

    def test_nothing_to_send(self):
        fake = FakeNotifier()
        assert notify.notify([fake], [GONE], "net") == ([], [])
        assert fake.sent == []

    def test_one_failure_does_not_stop_the_others(self):
        broken, working = FakeNotifier(fail=True), FakeNotifier()
        sent, errors = notify.notify([broken, working], [TELNET], "net")
        assert errors == ["fake failed"]
        assert len(working.sent) == 1


def test_alert_key_ignores_ip_changes_for_known_macs():
    moved = Alert(NEW.severity, NEW.kind, "new device", "192.168.1.67", NEW.mac)
    assert alert_key(moved) == alert_key(NEW)


class TestDesktop:
    def test_macos_passes_text_as_arguments(self, monkeypatch):
        monkeypatch.setattr(notify.platform, "system", lambda: "Darwin")
        hostile = Alert(
            Severity.WARNING, AlertKind.NEW_DEVICE, 'x" & do shell script "rm', "1.1.1.1"
        )

        command = DesktopNotifier().command(build_notification([hostile, NEW], "net"))

        assert command[0] == "osascript"
        assert all('do shell script "rm' not in part for part in command[:7])  # script lines
        assert command[-1] == '[WARNING] x" & do shell script "rm (+1 more)'

    def test_linux(self, monkeypatch):
        monkeypatch.setattr(notify.platform, "system", lambda: "Linux")
        command = DesktopNotifier().command(build_notification([TELNET], "net"))
        assert command[:2] == ["notify-send", "--app-name=NetGuard"]

    def test_unsupported_os(self, monkeypatch):
        monkeypatch.setattr(notify.platform, "system", lambda: "Windows")
        with pytest.raises(NotifyError):
            DesktopNotifier().command(build_notification([TELNET], "net"))

    def test_send_failure(self, monkeypatch):
        monkeypatch.setattr(notify.platform, "system", lambda: "Linux")

        def missing(*args, **kwargs):
            raise FileNotFoundError("notify-send")

        monkeypatch.setattr(notify.subprocess, "run", missing)
        with pytest.raises(NotifyError):
            DesktopNotifier().send(build_notification([TELNET], "net"))

    def test_send(self, monkeypatch):
        monkeypatch.setattr(notify.platform, "system", lambda: "Linux")
        calls = []
        monkeypatch.setattr(
            notify.subprocess,
            "run",
            lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0),
        )
        DesktopNotifier().send(build_notification([TELNET], "net"))
        assert calls[0][0] == "notify-send"


class TestWebhook:
    def test_rejects_non_http_url(self):
        with pytest.raises(ValueError):
            WebhookNotifier("file:///etc/passwd")

    def test_payload(self):
        payload = WebhookNotifier("https://example.com/hook").payload(
            build_notification([TELNET], "net")
        )
        assert payload["text"].startswith("NetGuard net: 1 alert: 1 critical\n[CRITICAL]")
        assert payload["content"] == payload["text"]
        assert payload["alerts"][0]["severity"] == "critical"
        assert payload["alerts"][0]["port"] == 23
        json.dumps(payload)  # must be serializable

    def test_send_posts_json(self, monkeypatch):
        requests = []

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(request, timeout):
            requests.append(request)
            return Response()

        monkeypatch.setattr(notify.urllib.request, "urlopen", fake_urlopen)
        WebhookNotifier("https://example.com/hook").send(build_notification([TELNET], "net"))

        [request] = requests
        assert request.get_method() == "POST"
        assert request.get_header("Content-type") == "application/json"
        assert json.loads(request.data)["alerts"][0]["kind"] == "risky_service"

    def test_send_failure(self, monkeypatch):
        def offline(request, timeout):
            raise urllib.error.URLError("offline")

        monkeypatch.setattr(notify.urllib.request, "urlopen", offline)
        with pytest.raises(NotifyError):
            WebhookNotifier("https://example.com/hook").send(build_notification([TELNET], "net"))


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout):
        self.host, self.port = host, port
        self.calls = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, message):
        self.calls.append(("send", message["To"], message["Subject"]))


class TestEmail:
    env = {
        "NETGUARD_SMTP_HOST": "smtp.example.com",
        "NETGUARD_SMTP_USER": "me@example.com",
        "NETGUARD_SMTP_PASSWORD": "secret",
    }

    def test_requires_host(self):
        with pytest.raises(ValueError, match="NETGUARD_SMTP_HOST"):
            EmailNotifier("me@example.com", env={})

    def test_bad_port(self):
        with pytest.raises(ValueError):
            EmailNotifier("me@example.com", env={**self.env, "NETGUARD_SMTP_PORT": "abc"})

    def test_message(self):
        message = EmailNotifier("you@example.com", env=self.env).message(
            build_notification([TELNET], "net")
        )
        assert message["From"] == "me@example.com"
        assert message["To"] == "you@example.com"
        assert "[CRITICAL] telnet open" in message.get_content()

    def test_send_uses_starttls_then_login(self, monkeypatch):
        FakeSMTP.instances = []
        monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)

        EmailNotifier("you@example.com", env=self.env).send(build_notification([TELNET], "net"))

        [server] = FakeSMTP.instances
        assert (server.host, server.port) == ("smtp.example.com", 587)
        assert server.calls[0] == "starttls"
        assert server.calls[1] == ("login", "me@example.com", "secret")
        assert server.calls[2][0] == "send"

    def test_port_465_uses_ssl(self, monkeypatch):
        FakeSMTP.instances = []
        monkeypatch.setattr(notify.smtplib, "SMTP_SSL", FakeSMTP)

        env = {**self.env, "NETGUARD_SMTP_PORT": "465"}
        EmailNotifier("you@example.com", env=env).send(build_notification([TELNET], "net"))
        assert "starttls" not in FakeSMTP.instances[0].calls

    def test_send_failure(self, monkeypatch):
        def refuse(*args, **kwargs):
            raise smtplib.SMTPConnectError(421, "busy")

        monkeypatch.setattr(notify.smtplib, "SMTP", refuse)
        with pytest.raises(NotifyError):
            EmailNotifier("you@example.com", env=self.env).send(build_notification([TELNET], "net"))
