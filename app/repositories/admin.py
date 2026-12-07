from __future__ import annotations

PAGE = 25


async def stats(conn):
    return await conn.fetchrow(
        "SELECT (SELECT count(*) FROM users) AS users, "
        "(SELECT count(*) FROM users WHERE email_verified_at IS NOT NULL) AS verified_users, "
        "(SELECT count(*) FROM users WHERE status='suspended') AS suspended_users, "
        "(SELECT count(*) FROM posts) AS posts, "
        "(SELECT count(*) FROM comments) AS comments, "
        "(SELECT count(*) FROM likes) AS likes, "
        "(SELECT count(*) FROM reports WHERE status IN ('open','reviewing')) AS open_reports, "
        "(SELECT count(*) FROM media) AS media_files")


async def list_users(conn, page: int):
    return await conn.fetch(
        "SELECT u.id, u.username::text AS username, u.email::text AS email, u.role, u.status, u.email_verified_at, u.created_at "
        "FROM users u ORDER BY u.id DESC LIMIT $1 OFFSET $2", PAGE + 1, page * PAGE)


async def get_user(conn, user_id: int):
    return await conn.fetchrow("SELECT id, username::text AS username, email::text AS email, role, status FROM users WHERE id=$1", user_id)


async def list_reports(conn, status: str | None, page: int):
    return await conn.fetch(
        "SELECT r.id, r.reporter_id, r.target_type, r.post_id, r.comment_id, r.reported_user_id, r.target_excerpt, r.category, r.explanation, r.status, r.resolution_note, r.reviewed_by, r.reviewed_at, r.created_at, ru.username::text AS reporter_username, p.public_id AS post_public_id, c.public_id AS comment_public_id, "
        "tu.username::text AS target_username "
        "FROM reports r JOIN users ru ON ru.id = r.reporter_id LEFT JOIN posts p ON p.id = r.post_id "
        "LEFT JOIN comments c ON c.id = r.comment_id LEFT JOIN users tu ON tu.id = r.reported_user_id "
        "WHERE ($1::text IS NULL OR r.status = $1) ORDER BY r.created_at DESC, r.id DESC LIMIT $2 OFFSET $3",
        status, PAGE + 1, page * PAGE)


async def get_report(conn, report_id: int):
    return await conn.fetchrow(
        "SELECT r.id, r.reporter_id, r.target_type, r.post_id, r.comment_id, r.reported_user_id, r.target_excerpt, r.category, r.explanation, r.status, r.resolution_note, r.reviewed_by, r.reviewed_at, r.created_at, ru.username::text AS reporter_username, p.public_id AS post_public_id, p.body AS post_body, "
        "c.public_id AS comment_public_id, c.body AS comment_body, tu.username::text AS target_username, "
        "tu.status AS target_user_status, tu.id AS target_user_id, pp.public_id AS comment_post_public_id "
        "FROM reports r JOIN users ru ON ru.id = r.reporter_id LEFT JOIN posts p ON p.id = r.post_id "
        "LEFT JOIN comments c ON c.id = r.comment_id LEFT JOIN posts pp ON pp.id = c.post_id "
        "LEFT JOIN users tu ON tu.id = r.reported_user_id WHERE r.id = $1", report_id)


async def set_report_status(conn, report_id: int, status: str, admin_id: int, note: str) -> bool:
    row = await conn.fetchrow(
        "UPDATE reports SET status=$2, reviewed_by=$3, reviewed_at=now(), resolution_note=$4 WHERE id=$1 RETURNING id",
        report_id, status, admin_id, note[:1000])
    return row is not None


async def resolve_reports_for(conn, kind: str, target_id: int, admin_id: int, note: str) -> None:
    col = {"post": "post_id", "comment": "comment_id", "user": "reported_user_id"}[kind]
    sql = {
        "post_id": "UPDATE reports SET status='actioned', reviewed_by=$2, reviewed_at=now(), resolution_note=$3 WHERE post_id=$1 AND status IN ('open','reviewing')",
        "comment_id": "UPDATE reports SET status='actioned', reviewed_by=$2, reviewed_at=now(), resolution_note=$3 WHERE comment_id=$1 AND status IN ('open','reviewing')",
        "reported_user_id": "UPDATE reports SET status='actioned', reviewed_by=$2, reviewed_at=now(), resolution_note=$3 WHERE reported_user_id=$1 AND status IN ('open','reviewing')",
    }[col]
    await conn.execute(sql, target_id, admin_id, note[:1000])


async def list_audit(conn, page: int):
    return await conn.fetch(
        "SELECT a.id, a.admin_id, a.action, a.target_type, a.target_id, a.details, a.ip, a.created_at, u.username::text AS admin_username FROM admin_audit_logs a LEFT JOIN users u ON u.id = a.admin_id "
        "ORDER BY a.created_at DESC, a.id DESC LIMIT $1 OFFSET $2", PAGE + 1, page * PAGE)
