"""The emails the app sends, in the same look as the app: white card on a pale page, green accents."""
from __future__ import annotations

from html import escape

GREEN = "#1f7a4a"
INK = "#111827"
MUTED = "#6b7280"
PAGE = "#f0f4f8"


def _layout(title: str, intro: str, button: tuple[str, str] | None, footer: str) -> str:
    btn = ""
    if button:
        label, url = button
        btn = (
            f'<tr><td style="padding:8px 0 20px"><a href="{escape(url, quote=True)}" '
            f'style="display:inline-block;background:{GREEN};color:#ffffff;text-decoration:none;'
            f'font-weight:600;font-size:15px;padding:12px 26px;border-radius:10px">{escape(label)}</a></td></tr>'
            f'<tr><td style="font-size:12px;color:{MUTED};padding-bottom:6px">Button not working? Paste this link into your browser:</td></tr>'
            f'<tr><td style="font-size:12px;word-break:break-all;padding-bottom:18px">'
            f'<a href="{escape(url, quote=True)}" style="color:{GREEN}">{escape(url)}</a></td></tr>'
        )
    return f"""<!doctype html>
<html><body style="margin:0;padding:0;background:{PAGE}">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{PAGE};padding:32px 12px">
<tr><td align="center">
<table role="presentation" width="520" cellpadding="0" cellspacing="0" style="max-width:520px;width:100%;background:#ffffff;border-radius:14px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:{INK}">
<tr><td style="padding:28px 32px 8px">
  <table role="presentation" cellpadding="0" cellspacing="0"><tr>
    <td style="background:#6bb57f;border-radius:10px;width:40px;height:40px;text-align:center;color:#ffffff;font-size:22px;font-weight:700;line-height:40px">&#10003;</td>
    <td style="padding-left:12px;font-size:18px;font-weight:700">AdGuard Admin</td>
  </tr></table>
</td></tr>
<tr><td style="padding:12px 32px 4px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">
  <tr><td style="font-size:20px;font-weight:700;padding:8px 0 10px">{escape(title)}</td></tr>
  <tr><td style="font-size:15px;line-height:1.55;color:{INK};padding-bottom:16px">{intro}</td></tr>
  {btn}
</table></td></tr>
<tr><td style="padding:0 32px 26px;border-top:1px solid #e5e7eb"><p style="font-size:12px;line-height:1.5;color:{MUTED};margin:16px 0 0">{footer}</p></td></tr>
</table>
<p style="font-size:12px;color:{MUTED};margin:14px 0 0;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif">AdGuard Admin &middot; DNS fleet manager</p>
</td></tr></table></body></html>"""


def activation(name: str, link: str, hours: int) -> tuple[str, str, str]:
    subject = "Activate your AdGuard Admin account"
    text = (f"Hi {name},\n\nThanks for signing up. Open this link to activate your account:\n{link}\n\n"
            f"The link works for {hours} hours. If you did not sign up, ignore this email and nothing happens.\n\nAdGuard Admin")
    html = _layout(
        "Activate your account",
        f"Hi {escape(name)}, thanks for signing up. Confirm your email address to activate your account.",
        ("Activate account", link),
        f"This link works for {hours} hours. If you did not sign up, you can ignore this email and nothing will happen.",
    )
    return subject, text, html


def password_reset(name: str, link: str, minutes: int) -> tuple[str, str, str]:
    subject = "Reset your AdGuard Admin password"
    text = (f"Hi {name},\n\nSomeone asked to reset the password for your account. Open this link to choose a new one:\n{link}\n\n"
            f"The link works for {minutes} minutes and only once. If this was not you, ignore this email; your password stays as it is.\n\nAdGuard Admin")
    html = _layout(
        "Reset your password",
        f"Hi {escape(name)}, someone asked to reset the password for your account. Use the button to choose a new one.",
        ("Choose a new password", link),
        f"This link works for {minutes} minutes and only once. If you did not ask for this, ignore this email; your password stays as it is.",
    )
    return subject, text, html


def test_message(to: str) -> tuple[str, str, str]:
    subject = "AdGuard Admin test email"
    text = f"This is a test email from AdGuard Admin, sent to {to}. If you can read it, mail is set up correctly."
    html = _layout(
        "Mail is working",
        f"This is a test email sent to <strong>{escape(to)}</strong>. If you can read it, AdGuard Admin can send mail.",
        None,
        "You asked for this test from System &rarr; Notifications.",
    )
    return subject, text, html


_DOT = {"bad": "#d64545", "ok": "#1f7a4a", "info": "#3b82c4"}


def alert_digest(items: list[tuple[str, str]], link: str, subject: str) -> tuple[str, str, str]:
    """items: (level, text) with level bad / ok / info."""
    text = subject + "\n\n" + "\n".join(f"- {t}" for _l, t in items) + f"\n\nOpen AdGuard Admin: {link}\n"
    rows = "".join(
        f'<tr><td style="vertical-align:top;padding:7px 10px 7px 0"><span style="display:inline-block;width:10px;height:10px;'
        f'border-radius:5px;background:{_DOT.get(level, MUTED)}"></span></td>'
        f'<td style="font-size:14px;line-height:1.5;padding:4px 0">{escape(msg)}</td></tr>'
        for level, msg in items
    )
    intro = f'<table role="presentation" cellpadding="0" cellspacing="0" width="100%">{rows}</table>'
    html = _layout(
        "Heads up" if any(level == "bad" for level, _ in items) else "Update",
        intro, ("Open AdGuard Admin", link),
        "You get this because mail alerts are switched on in System &rarr; Notifications. An admin can change who receives them and what they cover there.",
    )
    return subject, text, html
