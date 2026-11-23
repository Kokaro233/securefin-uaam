"""Data foundation

Revision ID: 0001
Revises:
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('users',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('email_normalized', sa.String(length=254), nullable=False),
    sa.Column('full_name', sa.String(length=120), nullable=False),
    sa.Column('password_hash', sa.String(length=512), nullable=False),
    sa.Column('role', sa.String(length=24), server_default=sa.text("'Customer'"), nullable=False),
    sa.Column('status', sa.String(length=32), server_default=sa.text("'PENDING_EMAIL'"), nullable=False),
    sa.Column('email_verified', sa.Boolean(), server_default=sa.text('false'), nullable=False),
    sa.Column('auth_version', sa.Integer(), server_default=sa.text('1'), nullable=False),
    sa.Column('password_changed_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("role IN ('Customer','Support_Staff','System_Admin')", name='ck_users_role'),
    sa.CheckConstraint("status IN ('PENDING_EMAIL','MFA_ENROLLMENT_REQUIRED','ACTIVE','DISABLED')", name='ck_users_status'),
    sa.CheckConstraint('auth_version >= 1', name='ck_users_auth_version'),
    sa.CheckConstraint('email_normalized = lower(btrim(email_normalized))', name='ck_users_email_normalized'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('email_normalized', name='uq_users_email')
    )
    op.create_table('demo_accounts',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('owner_user_id', sa.Uuid(), nullable=False),
    sa.Column('masked_account_no', sa.String(length=24), nullable=False),
    sa.Column('demo_balance', sa.Numeric(precision=14, scale=2), nullable=False),
    sa.ForeignKeyConstraint(['owner_user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_demo_accounts_owner_user_id'), 'demo_accounts', ['owner_user_id'], unique=False)
    op.create_table('email_challenges',
    sa.Column('challenge_id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('otp_hmac', sa.String(length=128), nullable=False),
    sa.Column('purpose', sa.String(length=32), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('attempts', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint('attempts >= 0', name='ck_email_challenges_attempts'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('challenge_id')
    )
    op.create_index(op.f('ix_email_challenges_user_id'), 'email_challenges', ['user_id'], unique=False)
    op.create_table('mfa_credentials',
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('encrypted_totp_secret', sa.LargeBinary(), nullable=False),
    sa.Column('key_version', sa.String(length=100), nullable=False),
    sa.Column('enabled_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_accepted_step', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('user_id')
    )
    op.create_table('mfa_recovery_codes',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('code_hash', sa.String(length=256), nullable=False),
    sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'code_hash', name='uq_mfa_recovery_user_hash')
    )
    op.create_table('oidc_identities',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('provider', sa.String(length=32), nullable=False),
    sa.Column('provider_sub', sa.String(length=255), nullable=False),
    sa.Column('linked_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('provider', 'provider_sub', name='uq_oidc_provider_sub'),
    sa.UniqueConstraint('user_id', 'provider', name='uq_oidc_user_provider')
    )
    op.create_table('security_events',
    sa.Column('event_id', sa.Uuid(), nullable=False),
    sa.Column('request_id', sa.Uuid(), nullable=False),
    sa.Column('actor_id', sa.Uuid(), nullable=True),
    sa.Column('event_type', sa.String(length=64), nullable=False),
    sa.Column('result', sa.String(length=24), nullable=False),
    sa.Column('occurred_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('metadata_redacted', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('event_id')
    )
    op.create_index(op.f('ix_security_events_actor_id'), 'security_events', ['actor_id'], unique=False)
    op.create_index(op.f('ix_security_events_request_id'), 'security_events', ['request_id'], unique=False)
    op.create_table('audit_outbox',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('event_id', sa.Uuid(), nullable=False),
    sa.Column('payload_hash', sa.String(length=64), nullable=False),
    sa.Column('delivery_state', sa.String(length=16), server_default=sa.text("'PENDING'"), nullable=False),
    sa.Column('attempts', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.CheckConstraint("delivery_state IN ('PENDING','DELIVERED','FAILED')", name='ck_audit_outbox_state'),
    sa.CheckConstraint('attempts >= 0', name='ck_audit_outbox_attempts'),
    sa.ForeignKeyConstraint(['event_id'], ['security_events.event_id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('event_id', name='uq_audit_outbox_event')
    )
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON users, email_challenges, mfa_credentials, "
        "mfa_recovery_codes, oidc_identities TO securefin_runtime"
    )
    op.execute("GRANT SELECT ON demo_accounts TO securefin_runtime")
    op.execute("GRANT SELECT, INSERT ON security_events, audit_outbox TO securefin_runtime")


def downgrade():
    op.drop_table('audit_outbox')
    op.drop_index(op.f('ix_security_events_request_id'), table_name='security_events')
    op.drop_index(op.f('ix_security_events_actor_id'), table_name='security_events')
    op.drop_table('security_events')
    op.drop_table('oidc_identities')
    op.drop_table('mfa_recovery_codes')
    op.drop_table('mfa_credentials')
    op.drop_index(op.f('ix_email_challenges_user_id'), table_name='email_challenges')
    op.drop_table('email_challenges')
    op.drop_index(op.f('ix_demo_accounts_owner_user_id'), table_name='demo_accounts')
    op.drop_table('demo_accounts')
    op.drop_table('users')
