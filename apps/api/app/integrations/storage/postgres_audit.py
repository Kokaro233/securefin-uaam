from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.modules.identity.models import ArchivedEvent


class ArchiveUnverified(Exception):
    pass


class Archive:
    def __init__(self, database):
        self.database = database

    async def write(self, event_id, payload, checksum):
        async with self.database.transaction() as session:
            await session.execute(insert(ArchivedEvent).values(
                event_id=event_id, payload=payload, checksum=checksum,
            ).on_conflict_do_nothing(index_elements=[ArchivedEvent.event_id]))
            saved = await session.scalar(select(ArchivedEvent).where(ArchivedEvent.event_id == event_id))
            if saved is None or saved.payload != payload or saved.checksum != checksum:
                raise ArchiveUnverified
            return saved.stored_at
