"""Initial Postify schema.

Revision ID: 0001
Revises:
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

UPGRADE = [
    "CREATE EXTENSION IF NOT EXISTS citext",
    """CREATE TABLE users (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        username citext NOT NULL UNIQUE CHECK (username ~ '^[A-Za-z0-9_]{3,30}$'),
        email citext NOT NULL UNIQUE CHECK (char_length(email) <= 254),
        password_hash text NOT NULL,
        role text NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
        status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
        email_verified_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )""",
    """CREATE TABLE user_profiles (
        user_id bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 50),
        bio text NOT NULL DEFAULT '' CHECK (char_length(bio) <= 500),
        avatar_media_id bigint,
        visibility text NOT NULL DEFAULT 'public' CHECK (visibility IN ('public','members','private')),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )""",
    """CREATE TABLE sessions (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        session_hash text NOT NULL UNIQUE,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL,
        revoked_at timestamptz,
        ip text,
        user_agent text CHECK (char_length(user_agent) <= 255)
    )""",
    "CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL",
    """CREATE TABLE email_verification_tokens (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash text NOT NULL UNIQUE,
        new_email citext,
        expires_at timestamptz NOT NULL,
        used_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )""",
    "CREATE INDEX evt_user_idx ON email_verification_tokens (user_id)",
    """CREATE TABLE password_reset_tokens (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash text NOT NULL UNIQUE,
        expires_at timestamptz NOT NULL,
        used_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )""",
    "CREATE INDEX prt_user_idx ON password_reset_tokens (user_id)",
    """CREATE TABLE posts (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        public_id text NOT NULL UNIQUE CHECK (public_id ~ '^[A-Za-z0-9_-]{12}$'),
        author_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        body text NOT NULL DEFAULT '' CHECK (char_length(body) <= 5000),
        visibility text NOT NULL DEFAULT 'public' CHECK (visibility IN ('public','members','private')),
        status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')),
        removed_reason text,
        like_count integer NOT NULL DEFAULT 0 CHECK (like_count >= 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        edited_at timestamptz
    )""",
    "CREATE INDEX posts_author_idx ON posts (author_id, created_at DESC)",
    "CREATE INDEX posts_feed_idx ON posts (id) WHERE status = 'active' AND visibility IN ('public','members')",
    """CREATE TABLE comments (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        public_id text NOT NULL UNIQUE CHECK (public_id ~ '^[A-Za-z0-9_-]{12}$'),
        post_id bigint NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
        author_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        body text NOT NULL DEFAULT '' CHECK (char_length(body) <= 2000),
        status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')),
        removed_reason text,
        like_count integer NOT NULL DEFAULT 0 CHECK (like_count >= 0),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        edited_at timestamptz
    )""",
    "CREATE INDEX comments_post_idx ON comments (post_id, created_at, id)",
    "CREATE INDEX comments_author_idx ON comments (author_id)",
    """CREATE TABLE media (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        owner_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        storage_key text NOT NULL UNIQUE,
        original_filename text CHECK (char_length(original_filename) <= 100),
        mime_type text NOT NULL,
        kind text NOT NULL CHECK (kind IN ('image','video')),
        size_bytes bigint NOT NULL CHECK (size_bytes > 0),
        post_id bigint REFERENCES posts(id) ON DELETE CASCADE,
        comment_id bigint REFERENCES comments(id) ON DELETE CASCADE,
        position smallint NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK (post_id IS NULL OR comment_id IS NULL)
    )""",
    "CREATE INDEX media_post_idx ON media (post_id) WHERE post_id IS NOT NULL",
    "CREATE INDEX media_comment_idx ON media (comment_id) WHERE comment_id IS NOT NULL",
    "CREATE INDEX media_owner_idx ON media (owner_id)",
    "ALTER TABLE user_profiles ADD CONSTRAINT user_profiles_avatar_fk FOREIGN KEY (avatar_media_id) REFERENCES media(id) ON DELETE SET NULL",
    """CREATE TABLE likes (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        post_id bigint REFERENCES posts(id) ON DELETE CASCADE,
        comment_id bigint REFERENCES comments(id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((post_id IS NOT NULL)::int + (comment_id IS NOT NULL)::int = 1)
    )""",
    "CREATE UNIQUE INDEX likes_user_post_uq ON likes (user_id, post_id) WHERE post_id IS NOT NULL",
    "CREATE UNIQUE INDEX likes_user_comment_uq ON likes (user_id, comment_id) WHERE comment_id IS NOT NULL",
    "CREATE INDEX likes_post_idx ON likes (post_id) WHERE post_id IS NOT NULL",
    "CREATE INDEX likes_comment_idx ON likes (comment_id) WHERE comment_id IS NOT NULL",
    """CREATE TABLE reports (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        reporter_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        target_type text NOT NULL CHECK (target_type IN ('post','comment','user')),
        post_id bigint REFERENCES posts(id) ON DELETE SET NULL,
        comment_id bigint REFERENCES comments(id) ON DELETE SET NULL,
        reported_user_id bigint REFERENCES users(id) ON DELETE SET NULL,
        target_excerpt text NOT NULL DEFAULT '' CHECK (char_length(target_excerpt) <= 300),
        category text NOT NULL CHECK (category IN ('spam','harassment','hate','sexual','violence','illegal','other')),
        explanation text NOT NULL DEFAULT '' CHECK (char_length(explanation) <= 1000),
        status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewing','actioned','dismissed')),
        resolution_note text CHECK (char_length(resolution_note) <= 1000),
        reviewed_by bigint REFERENCES users(id) ON DELETE SET NULL,
        reviewed_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((post_id IS NULL OR target_type = 'post')
           AND (comment_id IS NULL OR target_type = 'comment')
           AND (reported_user_id IS NULL OR target_type = 'user'))
    )""",
    "CREATE UNIQUE INDEX reports_open_post_uq ON reports (reporter_id, post_id) WHERE post_id IS NOT NULL AND status IN ('open','reviewing')",
    "CREATE UNIQUE INDEX reports_open_comment_uq ON reports (reporter_id, comment_id) WHERE comment_id IS NOT NULL AND status IN ('open','reviewing')",
    "CREATE UNIQUE INDEX reports_open_user_uq ON reports (reporter_id, reported_user_id) WHERE reported_user_id IS NOT NULL AND status IN ('open','reviewing')",
    "CREATE INDEX reports_status_idx ON reports (status, created_at DESC)",
    """CREATE TABLE admin_audit_logs (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        admin_id bigint REFERENCES users(id) ON DELETE SET NULL,
        action text NOT NULL,
        target_type text NOT NULL,
        target_id text NOT NULL,
        details text NOT NULL DEFAULT '' CHECK (char_length(details) <= 2000),
        ip text,
        created_at timestamptz NOT NULL DEFAULT now()
    )""",
    "CREATE INDEX audit_created_idx ON admin_audit_logs (created_at DESC, id DESC)",
    """CREATE FUNCTION audit_log_immutable() RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'admin_audit_logs is append-only';
    END;
    $$ LANGUAGE plpgsql""",
    """CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON admin_audit_logs
        FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()""",
    """CREATE TABLE feed_sessions (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id bigint REFERENCES users(id) ON DELETE CASCADE,
        audience text NOT NULL CHECK (audience IN ('public','members')),
        total integer NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL
    )""",
    "CREATE INDEX feed_sessions_expiry_idx ON feed_sessions (expires_at)",
    """CREATE TABLE feed_session_posts (
        feed_session_id uuid NOT NULL REFERENCES feed_sessions(id) ON DELETE CASCADE,
        position integer NOT NULL CHECK (position > 0),
        post_id bigint NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
        PRIMARY KEY (feed_session_id, position),
        UNIQUE (feed_session_id, post_id)
    )""",
]

DOWNGRADE = [
    "DROP TABLE IF EXISTS feed_session_posts",
    "DROP TABLE IF EXISTS feed_sessions",
    "DROP TRIGGER IF EXISTS audit_log_no_update ON admin_audit_logs",
    "DROP TABLE IF EXISTS admin_audit_logs",
    "DROP FUNCTION IF EXISTS audit_log_immutable()",
    "DROP TABLE IF EXISTS reports",
    "DROP TABLE IF EXISTS likes",
    "ALTER TABLE user_profiles DROP CONSTRAINT IF EXISTS user_profiles_avatar_fk",
    "DROP TABLE IF EXISTS media",
    "DROP TABLE IF EXISTS comments",
    "DROP TABLE IF EXISTS posts",
    "DROP TABLE IF EXISTS password_reset_tokens",
    "DROP TABLE IF EXISTS email_verification_tokens",
    "DROP TABLE IF EXISTS sessions",
    "DROP TABLE IF EXISTS user_profiles",
    "DROP TABLE IF EXISTS users",
]


def upgrade() -> None:
    bind = op.get_bind()
    for stmt in UPGRADE:
        bind.exec_driver_sql(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    for stmt in DOWNGRADE:
        bind.exec_driver_sql(stmt)
