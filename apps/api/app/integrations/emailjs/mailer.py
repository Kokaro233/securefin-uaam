import logging
from datetime import UTC, datetime
from os import environ

import httpx
from anyio import sleep
from redis.exceptions import RedisError

from app.deployment import secret
from app.modules.email_verification.challenges import EMAIL_OTP, RESET

URL = "https://api.emailjs.com/api/v1.0/email/send"
log = logging.getLogger("securefin.mail")


class EmailJsMailer:
    def __init__(self, redis, client):
        self.redis, self.client = redis, client
        self.service = environ.get("EMAILJS_SERVICE_ID")
        self.public_key = environ.get("EMAILJS_PUBLIC_KEY")
        self.private_key = secret("EMAILJS_PRIVATE_KEY")
        self.templates = {
            EMAIL_OTP: environ.get("EMAILJS_OTP_TEMPLATE_ID"),
            RESET: environ.get("EMAILJS_RESET_TEMPLATE_ID"),
        }
        if self.templates[RESET] and self.templates[RESET] == self.templates[EMAIL_OTP]:
            raise RuntimeError("Email verification and password reset need separate templates")

    def ready(self, purpose):
        return all((self.service, self.public_key, self.private_key, self.templates.get(purpose)))

    async def deliver(self, address, purpose, secret, expires_at, request_id):
        try:
            for attempt in range(3):
                if await self.redis.set("securefin:emailjs:dispatch", "1", nx=True, px=1100):
                    break
                if attempt < 2:
                    await sleep(1.1)
            else:
                log.warning("Email delivery throttled for request %s", request_id)
                return False
            if expires_at <= datetime.now(UTC):
                return False
            payload = {
                "service_id": self.service, "template_id": self.templates[purpose],
                "user_id": self.public_key, "accessToken": self.private_key,
                "template_params": {
                    "email": address, "time": expires_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    ("passcode" if purpose == EMAIL_OTP else "reset_token"): secret,
                },
            }
            response = await self.client.post(URL, json=payload)
            if not response.is_success:
                log.warning("Email delivery rejected for request %s (HTTP %s)", request_id, response.status_code)
            return response.is_success
        except (RedisError, httpx.HTTPError) as exc:
            log.warning("Email delivery failed for request %s (%s)", request_id, type(exc).__name__)
            return False
