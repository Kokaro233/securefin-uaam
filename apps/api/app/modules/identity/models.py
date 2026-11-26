from datetime import datetime
from decimal import Decimal
from typing import ClassVar
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    type_annotation_map: ClassVar = {datetime: DateTime(timezone=True)}


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("email_normalized", name="uq_users_email"),
        CheckConstraint("email_normalized = lower(btrim(email_normalized))", name="ck_users_email_normalized"),
        CheckConstraint("role IN ('Customer','Support_Staff','System_Admin')", name="ck_users_role"),
        CheckConstraint(
            "status IN ('PENDING_EMAIL','MFA_ENROLLMENT_REQUIRED','ACTIVE','DISABLED')",
            name="ck_users_status",
        ),
        CheckConstraint("auth_version >= 1", name="ck_users_auth_version"),
        CheckConstraint("(status = 'PENDING_EMAIL' AND NOT email_verified) OR (status IN ('ACTIVE','MFA_ENROLLMENT_REQUIRED') AND email_verified) OR status = 'DISABLED'", name="ck_users_email_state"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    email_normalized: Mapped[str] = mapped_column(String(254))
    full_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(24), server_default=text("'Customer'"))
    status: Mapped[str] = mapped_column(String(32), server_default=text("'PENDING_EMAIL'"))
    email_verified: Mapped[bool] = mapped_column(Boolean, server_default=false())
    auth_version: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    password_changed_at: Mapped[datetime | None]


class EmailChallenge(Base):
    __tablename__ = "email_challenges"
    __table_args__ = (
        CheckConstraint("attempts >= 0", name="ck_email_challenges_attempts"),
        Index("ix_email_challenges_user_purpose_created", "user_id", "purpose", "created_at"),
    )
    challenge_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    binding: Mapped[dict | None] = mapped_column(JSONB)
    otp_hmac: Mapped[str] = mapped_column(String(128))
    purpose: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    consumed_at: Mapped[datetime | None]


class MfaCredential(Base):
    __tablename__ = "mfa_credentials"
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    encrypted_totp_secret: Mapped[bytes]
    key_version: Mapped[str] = mapped_column(String(100))
    enabled_at: Mapped[datetime | None]
    last_accepted_step: Mapped[int | None]
    enrollment_challenge_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("email_challenges.challenge_id", ondelete="SET NULL", name="fk_mfa_enrollment_challenge"),
    )


class MfaRecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"
    __table_args__ = (UniqueConstraint("user_id", "code_hash", name="uq_mfa_recovery_user_hash"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    code_hash: Mapped[str] = mapped_column(String(256))
    key_version: Mapped[str] = mapped_column(String(64), server_default=text("'local-v1'"))
    used_at: Mapped[datetime | None]


class OidcIdentity(Base):
    __tablename__ = "oidc_identities"
    __table_args__ = (
        UniqueConstraint("provider", "provider_sub", name="uq_oidc_provider_sub"),
        UniqueConstraint("user_id", "provider", name="uq_oidc_user_provider"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    provider: Mapped[str] = mapped_column(String(32))
    provider_sub: Mapped[str] = mapped_column(String(255))
    linked_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DemoAccount(Base):
    __tablename__ = "demo_accounts"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    masked_account_no: Mapped[str] = mapped_column(String(24))
    demo_balance: Mapped[Decimal] = mapped_column(Numeric(14, 2))


class SecurityEvent(Base):
    __tablename__ = "security_events"
    event_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    request_id: Mapped[UUID] = mapped_column(index=True)
    actor_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    subject_id: Mapped[UUID | None] = mapped_column(Uuid, index=True)
    event_type: Mapped[str] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(24))
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
    metadata_redacted: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))


class AuditOutbox(Base):
    __tablename__ = "audit_outbox"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_audit_outbox_event"),
        CheckConstraint("attempts >= 0", name="ck_audit_outbox_attempts"),
        CheckConstraint("delivery_state IN ('PENDING','DELIVERED','FAILED')", name="ck_audit_outbox_state"),
        Index("ix_audit_outbox_due", "next_attempt_at", "id", postgresql_where=text("delivery_state <> 'DELIVERED'")),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    event_id: Mapped[UUID] = mapped_column(ForeignKey("security_events.event_id", ondelete="RESTRICT"))
    payload_hash: Mapped[str] = mapped_column(String(64))
    delivery_state: Mapped[str] = mapped_column(String(16), server_default=text("'PENDING'"))
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    payload: Mapped[str | None] = mapped_column(Text)
    next_attempt_at: Mapped[datetime] = mapped_column(server_default=func.now())
    lease_id: Mapped[UUID | None]
    etag: Mapped[str | None] = mapped_column(String(128))
    version_id: Mapped[str | None] = mapped_column(Text)
    archived_at: Mapped[datetime | None]
    retention_mode: Mapped[str | None] = mapped_column(String(16))
    archive_checksum: Mapped[str | None] = mapped_column(String(64))
    retain_until: Mapped[datetime | None]


class ArchivedEvent(Base):
    __tablename__ = "events"
    __table_args__: ClassVar = {"schema": "audit_archive"}

    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    payload: Mapped[str] = mapped_column(Text)
    checksum: Mapped[str] = mapped_column(String(64))
    stored_at: Mapped[datetime] = mapped_column(server_default=func.now())



class MailJob(Base):
    __tablename__ = "mail_jobs"
    id: Mapped[UUID] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(32))
    ciphertext: Mapped[bytes]
    expires_at: Mapped[datetime]
    next_attempt_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)
    delivered_at: Mapped[datetime | None]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    lease_id: Mapped[UUID | None]
    lease_until: Mapped[datetime | None]


class DemoSandbox(Base):
    __tablename__ = "demo_sandboxes"
    __table_args__ = (UniqueConstraint("owner_user_id", name="uq_demo_sandbox_owner"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    state: Mapped[dict] = mapped_column(JSONB)
