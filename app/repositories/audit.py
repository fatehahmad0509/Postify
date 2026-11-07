from __future__ import annotations


async def log(conn, admin_id: int, action: str, target_type: str, target_id, details: str, ip: str) -> None:
    await conn.execute(
        "INSERT INTO admin_audit_logs (admin_id, action, target_type, target_id, details, ip) VALUES ($1,$2,$3,$4,$5,$6)",
        admin_id, action, target_type, str(target_id), details[:2000], ip[:64])
