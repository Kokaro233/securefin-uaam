import asyncio
import logging
from typing import NamedTuple

import httpx
from sqlalchemy.exc import SQLAlchemyError

from app.deployment import secret
from app.integrations.database.session import Database, database_url
from app.integrations.emailjs.mailer import EmailJsMailer
from app.integrations.redis.connection import connection
from app.modules.email_verification.challenges import EMAIL_OTP, RESET, Challenges
from app.modules.email_verification.delivery import deliver_one
from app.workers.health import heartbeat

log = logging.getLogger("securefin.mail")


class Delivery(NamedTuple):
    database: Database
    challenges: Challenges
    mailer: EmailJsMailer


async def main():
    key = bytes.fromhex(secret("AUTH_TOKEN_KEY") or "")
    url = database_url()
    if len(key) < 32 or not url:
        raise RuntimeError("Mail delivery requires the database and challenge encryption key")
    database, redis = Database(url), connection()
    try:
        async with httpx.AsyncClient(timeout=6, follow_redirects=False, trust_env=False) as client:
            delivery = Delivery(database, Challenges(key), EmailJsMailer(redis, client))
            if not all(delivery.mailer.ready(purpose) for purpose in (EMAIL_OTP, RESET)):
                raise RuntimeError("Configure email delivery templates and credentials")
            while True:
                try:
                    delivered = await deliver_one(delivery)
                    heartbeat("mail")
                    if not delivered:
                        await asyncio.sleep(2)
                except SQLAlchemyError as exc:
                    log.warning("Mail queue unavailable (%s)", type(exc).__name__)
                    await asyncio.sleep(5)
    finally:
        await redis.aclose()
        await database.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
