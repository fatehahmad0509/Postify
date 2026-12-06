"""Posts and comments no longer have a moderation status: admins delete them for real.

Posts and comments that were already marked 'removed' are deleted here (their comments, media rows, likes and feed rows cascade;
reports keep their text snapshot with post_id/comment_id set to NULL). With STORAGE_BACKEND=database the orphaned blobs are
purged by the periodic sweeper; with STORAGE_BACKEND=local the files of those posts and comments stay on disk.

Revision ID: 0003
Revises: 0002
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("DELETE FROM posts WHERE status = 'removed'")
    bind.exec_driver_sql("DELETE FROM comments WHERE status = 'removed'")
    bind.exec_driver_sql("DROP INDEX IF EXISTS posts_feed_idx")
    bind.exec_driver_sql("ALTER TABLE posts DROP COLUMN status, DROP COLUMN removed_reason")
    bind.exec_driver_sql("ALTER TABLE comments DROP COLUMN status, DROP COLUMN removed_reason")
    bind.exec_driver_sql("CREATE INDEX posts_feed_idx ON posts (id) WHERE visibility IN ('public','members')")


def downgrade() -> None:
    # Deleted posts cannot come back; the columns are restored with every remaining post active.
    bind = op.get_bind()
    bind.exec_driver_sql("DROP INDEX IF EXISTS posts_feed_idx")
    bind.exec_driver_sql("ALTER TABLE posts ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')), "
                         "ADD COLUMN removed_reason text")
    bind.exec_driver_sql("ALTER TABLE comments ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')), "
                         "ADD COLUMN removed_reason text")
    bind.exec_driver_sql("CREATE INDEX posts_feed_idx ON posts (id) WHERE status = 'active' AND visibility IN ('public','members')")
