"""Shared Jinja2 environment (autoescape ON for everything)."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

TEMPLATE_DIR = Path(__file__).parent / "templates"

env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True, trim_blocks=True, lstrip_blocks=True)

NOTICES = {
    "verified": "Email verified. You can now log in.",
    "registered": "Account created. Check your email to verify your address.",
    "reset_sent": "If that address is registered, a reset link is on its way.",
    "password_reset": "Password updated. Please log in.",
    "password_changed": "Password changed. Other sessions were signed out.",
    "email_pending": "Check your new address for a confirmation link.",
    "verification_sent": "Verification email sent.",
    "profile_saved": "Profile saved.",
    "post_created": "Post published.",
    "post_updated": "Post updated.",
    "post_deleted": "Post deleted.",
    "comment_deleted": "Comment deleted.",
    "reported": "Thanks, your report was submitted.",
    "logged_out": "You have been logged out.",
    "done": "Done.",
}


def fmt_dt(value) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else ""


env.filters["dt"] = fmt_dt
