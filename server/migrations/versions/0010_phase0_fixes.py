"""Fix missing DELETE grant on channel_key_envelopes and add lookup indexes."""

from alembic import op
from server.settings import runtime_db_role

revision = "0010_phase0_fixes"
down_revision = "0009_key_rotation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX IF NOT EXISTS devices_user_id_idx ON devices (user_id)")
    op.execute(
        "CREATE INDEX IF NOT EXISTS channel_key_envelopes_recipient_idx "
        "ON channel_key_envelopes (recipient_device_id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS channel_key_envelopes_sender_idx "
        "ON channel_key_envelopes (sender_device_id)"
    )
    if role := runtime_db_role():
        quoted = op.get_bind().dialect.identifier_preparer.quote_identifier(role)
        op.execute(f"GRANT DELETE ON channel_key_envelopes TO {quoted}")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS channel_key_envelopes_sender_idx")
    op.execute("DROP INDEX IF EXISTS channel_key_envelopes_recipient_idx")
    op.execute("DROP INDEX IF EXISTS devices_user_id_idx")
