"""Store media bytes in PostgreSQL (separate table so metadata queries never load blobs).

Revision ID: 0002
Revises: 0001
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql(
        """CREATE TABLE media_blobs (
            media_key text PRIMARY KEY CHECK (media_key ~ '^[0-9a-f]{32}\\.(jpg|png|webp|gif|mp4|webm)$'),
            data bytea NOT NULL CHECK (octet_length(data) > 0),
            created_at timestamptz NOT NULL DEFAULT now()
        )""")
    bind.exec_driver_sql("ALTER TABLE media_blobs ALTER COLUMN data SET STORAGE EXTERNAL")  # already compressed formats: skip pglz
    bind.exec_driver_sql("CREATE INDEX media_blobs_created_idx ON media_blobs (created_at)")


def downgrade() -> None:
    op.get_bind().exec_driver_sql("DROP TABLE IF EXISTS media_blobs")
