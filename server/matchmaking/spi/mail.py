"""MailSender SPI: delivery backend for OTP-style verifiers."""
from abc import ABC, abstractmethod


class MailSender(ABC):
    @abstractmethod
    def send(self, to: str, subject: str, body: str) -> None: ...
