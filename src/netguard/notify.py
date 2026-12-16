"""Send alerts somewhere a person will see them: the desktop, a webhook, or email."""

import json
import os
import platform
import smtplib
import subprocess
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from email.message import EmailMessage

from netguard import __version__
from netguard.detector import Alert, summarize
from netguard.risk import Severity

MAX_LISTED = 10  # alerts listed in one notification; the rest are counted


class NotifyError(Exception):
    """A notification could not be delivered."""


@dataclass
class Notification:
    title: str
    body: str
    alerts: list[Alert]


def build_notification(alerts: list[Alert], network: str) -> Notification:
    lines = [f"[{a.severity.value.upper()}] {a.message}" for a in alerts[:MAX_LISTED]]
    if len(alerts) > MAX_LISTED:
        lines.append(f"...and {len(alerts) - MAX_LISTED} more")
    return Notification(
        title=f"NetGuard {network}: {summarize(alerts)}",
        body="\n".join(lines),
        alerts=alerts,
    )


class DesktopNotifier:
    """A pop-up notification on macOS (osascript) or Linux (notify-send)."""

    name = "desktop"

    def command(self, notification: Notification) -> list[str]:
        title = notification.title
        body = notification.body.split("\n", 1)[0]  # pop-ups only show a line or two
        if len(notification.alerts) > 1:
            body += f" (+{len(notification.alerts) - 1} more)"

        system = platform.system()
        if system == "Darwin":
            # Text goes in as arguments, never pasted into the script, so a hostile
            # hostname (it comes from the network) can't inject AppleScript.
            return [
                "osascript",
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
                title,
                body,
            ]
        if system == "Linux":
            return ["notify-send", "--app-name=NetGuard", title, body]
        raise NotifyError(f"desktop notifications are not supported on {system}")

    def send(self, notification: Notification) -> None:
        try:
            subprocess.run(self.command(notification), check=True, capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            raise NotifyError(f"desktop notification failed: {exc}") from exc


class WebhookNotifier:
    """POST the alerts as JSON. Works with Slack ("text") and Discord ("content")."""

    name = "webhook"

    def __init__(self, url: str):
        if not url.startswith(("https://", "http://")):
            raise ValueError(f"webhook URL must start with https:// or http://: {url!r}")
        self.url = url

    def payload(self, notification: Notification) -> dict:
        text = f"{notification.title}\n{notification.body}"
        return {
            "text": text,
            "content": text[:2000],  # Discord's message limit
            "alerts": [
                {**asdict(a), "severity": a.severity.value, "kind": a.kind.value}
                for a in notification.alerts
            ],
        }

    def send(self, notification: Notification) -> None:
        request = urllib.request.Request(
            self.url,
            data=json.dumps(self.payload(notification)).encode(),
            headers={"Content-Type": "application/json", "User-Agent": f"netguard/{__version__}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10):
                pass
        except (urllib.error.URLError, OSError) as exc:
            raise NotifyError(f"webhook failed: {exc}") from exc


class EmailNotifier:
    """Send an email through an SMTP server configured with environment variables.

    NETGUARD_SMTP_HOST (required), NETGUARD_SMTP_PORT (default 587),
    NETGUARD_SMTP_USER, NETGUARD_SMTP_PASSWORD, NETGUARD_SMTP_FROM.
    The password lives in the environment so it never appears in shell history.
    """

    name = "email"

    def __init__(self, to: str, env: Mapping[str, str] | None = None):
        env = os.environ if env is None else env
        self.to = to
        self.host = env.get("NETGUARD_SMTP_HOST", "")
        if not self.host:
            raise ValueError("email needs the NETGUARD_SMTP_HOST environment variable")
        try:
            self.port = int(env.get("NETGUARD_SMTP_PORT", "587"))
        except ValueError:
            raise ValueError("NETGUARD_SMTP_PORT must be a number") from None
        self.user = env.get("NETGUARD_SMTP_USER", "")
        self.password = env.get("NETGUARD_SMTP_PASSWORD", "")
        self.sender = env.get("NETGUARD_SMTP_FROM") or self.user or f"netguard@{self.host}"

    def message(self, notification: Notification) -> EmailMessage:
        message = EmailMessage()
        message["Subject"] = notification.title
        message["From"] = self.sender
        message["To"] = self.to
        message.set_content(notification.body + "\n\nSent by NetGuard.\n")
        return message

    def send(self, notification: Notification) -> None:
        try:
            if self.port == 465:  # implicit TLS
                server = smtplib.SMTP_SSL(self.host, self.port, timeout=20)
            else:
                server = smtplib.SMTP(self.host, self.port, timeout=20)
            with server:
                if self.port != 465:
                    server.starttls()  # never send the password unencrypted
                if self.user:
                    server.login(self.user, self.password)
                server.send_message(self.message(notification))
        except (smtplib.SMTPException, OSError) as exc:
            raise NotifyError(f"email failed: {exc}") from exc


def alert_key(alert: Alert) -> tuple:
    """What makes two alerts "the same", so a repeated one isn't sent again."""
    return (alert.kind, alert.mac or alert.ip, alert.port)


def notify(
    notifiers: list,
    alerts: list[Alert],
    network: str,
    min_severity: Severity = Severity.WARNING,
    already_sent: set[tuple] | None = None,
) -> tuple[list[Alert], list[str]]:
    """Send alerts at or above min_severity that aren't in already_sent.

    Returns (alerts sent, error messages); a failing notifier never stops the others.
    """
    already_sent = already_sent or set()
    to_send = [
        a
        for a in alerts
        if a.severity.rank >= min_severity.rank and alert_key(a) not in already_sent
    ]
    if not notifiers or not to_send:
        return [], []

    notification = build_notification(to_send, network)
    errors = []
    for notifier in notifiers:
        try:
            notifier.send(notification)
        except NotifyError as exc:
            errors.append(str(exc))
    return to_send, errors
