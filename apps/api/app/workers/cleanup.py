import asyncio
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select

from app.integrations.database.session import Database, database_url
from app.modules.identity.models import (
    EmailChallenge,
    MailJob,
    MfaCredential,
    MfaRecoveryCode,
)


async def cleanup():
    database = Database(database_url("MIGRATION_DATABASE_URL"))
    cutoff = datetime.now(UTC) - timedelta(days=1)
    try:
        async with database.transaction() as db:
            used_codes = select(MfaRecoveryCode.id).where(MfaRecoveryCode.used_at < cutoff).limit(500)
            await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.id.in_(used_codes)))
            jobs = select(MailJob.id).where(MailJob.expires_at < cutoff).limit(500)
            await db.execute(delete(MailJob).where(MailJob.id.in_(jobs)))
            referenced = select(MfaCredential.enrollment_challenge_id).where(
                MfaCredential.enrollment_challenge_id.is_not(None))
            expired = select(EmailChallenge.challenge_id).where(
                EmailChallenge.expires_at < cutoff, EmailChallenge.challenge_id.not_in(referenced),
            ).limit(500)
            await db.execute(delete(EmailChallenge).where(EmailChallenge.challenge_id.in_(expired)))
    finally:
        await database.close()


if __name__ == "__main__":
    asyncio.run(cleanup())
