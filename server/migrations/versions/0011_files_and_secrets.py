"""Encrypted file metadata and burn-after-read secret bundles (.env)."""

from alembic import op
from server.settings import runtime_db_role

revision = "0011_files_and_secrets"
down_revision = "0010_phase0_fixes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE channel_files (
            id uuid PRIMARY KEY,
            channel_id uuid NOT NULL REFERENCES channels(id),
            uploader_device_id uuid NOT NULL REFERENCES devices(id),
            key_id uuid,
            meta_nonce bytea NOT NULL CHECK (octet_length(meta_nonce) = 12),
            encrypted_metadata bytea NOT NULL CHECK (octet_length(encrypted_metadata) BETWEEN 16 AND 8192),
            wrapped_dek bytea NOT NULL CHECK (octet_length(wrapped_dek) BETWEEN 48 AND 512),
            dek_nonce bytea NOT NULL CHECK (octet_length(dek_nonce) = 12),
            ciphertext_size bigint NOT NULL CHECK (ciphertext_size >= 16),
            sha256_ciphertext bytea NOT NULL CHECK (octet_length(sha256_ciphertext) = 32),
            storage_key text NOT NULL UNIQUE,
            is_historical boolean NOT NULL DEFAULT false,
            expires_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("CREATE INDEX channel_files_channel_idx ON channel_files (channel_id, created_at DESC)")

    op.execute("""
        CREATE TABLE secret_bundles (
            id uuid PRIMARY KEY,
            channel_id uuid NOT NULL REFERENCES channels(id),
            sender_device_id uuid NOT NULL REFERENCES devices(id),
            recipient_device_id uuid NOT NULL REFERENCES devices(id),
            variable_names text[] NOT NULL DEFAULT '{}',
            envelope bytea,
            nonce bytea,
            ciphertext bytea,
            expires_at timestamptz NOT NULL,
            consumed_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
    """)
    op.execute("CREATE INDEX secret_bundles_recipient_idx ON secret_bundles (recipient_device_id, expires_at)")

    if role := runtime_db_role():
        quoted = op.get_bind().dialect.identifier_preparer.quote_identifier(role)
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON channel_files, secret_bundles TO {quoted}")


def downgrade() -> None:
    op.drop_table("secret_bundles")
    op.drop_table("channel_files")
