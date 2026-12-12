"""SMTP delivery for scheduled reports (Mailpit in development)."""

import os
import smtplib
from email.message import EmailMessage


class SmtpMailer:
    def __init__(
        self,
        host: str = "",
        port: int = 25,
        sender: str = "soc-center@localhost",
        transport=None,
    ):
        self.host = host
        self.port = int(port)
        self.sender = sender
        self._transport = transport or self._smtp

    @classmethod
    def from_env(cls) -> "SmtpMailer":
        return cls(
            host=os.environ.get("SMTP_HOST", ""),
            port=int(os.environ.get("SMTP_PORT", "25")),
            sender=os.environ.get("MAIL_FROM", "soc-center@localhost"),
        )

    @property
    def configured(self) -> bool:
        return bool(self.host)

    def _smtp(self, message: EmailMessage) -> None:
        with smtplib.SMTP(self.host, self.port, timeout=30) as client:
            client.send_message(message)

    def send_report(
        self,
        recipients: list[str],
        subject: str,
        text: str,
        report_format: str,
        payload: bytes,
    ) -> None:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = ", ".join(recipients)
        message["Subject"] = subject
        message.set_content(text)
        if report_format == "markdown":
            message.add_attachment(
                payload, maintype="text", subtype="markdown", filename="findings.md"
            )
        elif report_format == "pdf":
            message.add_attachment(
                payload, maintype="application", subtype="pdf", filename="findings.pdf"
            )
        self._transport(message)
