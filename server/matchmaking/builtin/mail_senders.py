import logging

from ..spi.mail import MailSender

log = logging.getLogger("matchmaking.mail")


class ConsoleMailSender(MailSender):
    """Dev fallback: logs the message instead of sending."""

    def send(self, to: str, subject: str, body: str) -> None:
        log.warning("[mail -> %s] %s\n%s", to, subject, body)


class InMemoryMailSender(MailSender):
    """Test outbox."""

    def __init__(self):
        self.outbox: list[tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.outbox.append((to, subject, body))
