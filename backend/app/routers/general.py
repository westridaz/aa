"""System → General: how the app looks by default (font, language, date and time) and its branding.

These are the defaults. Everybody can override them for themselves in their profile; the choice is kept
in their own browser. The values are public on purpose: the sign-in page needs the brand name and language."""
from __future__ import annotations

import logging
import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ..backup import valid_timezone
from ..deps import RequireAdmin, SessionDep
from ..models import AppSetting

router = APIRouter(prefix="/api/general", tags=["general"])
logger = logging.getLogger("adguard_admin.general")

KEY = "appearance"
FONTS = (
    "system",
    "geist",
    "inter",
    "plus-jakarta-sans",
    "dm-sans",
    "outfit",
    "space-grotesk",
    "sofia-sans",
    "nunito",
    "poppins",
    "montserrat",
    "raleway",
    "manrope",
    "roboto",
    "open-sans",
    "lato",
    "source-sans-3",
    "work-sans",
    "fira-sans",
    "ibm-plex-sans",
    "public-sans",
    "ubuntu",
    "jetbrains-mono",
    "fira-code",
    "quicksand",
    "comfortaa",
    "arial",
    "serif",
    "mono",
)
SIZES = ("xs", "sm", "normal", "md", "lg", "xl")
LANGUAGES = ("", "en", "nl")          # empty: follow the browser
TIME_FORMATS = ("24h", "12h")
DATE_FORMATS = ("DD.MM.YYYY", "DD/MM/YYYY", "MM/DD/YYYY", "YYYY-MM-DD")
SERVER_NAMES = ("short", "full")      # lb-1 or lb-1.example.com
DEFAULTS = {
    "font": "system", "font_size": "normal", "language": "", "time_format": "24h", "date_format": "DD.MM.YYYY",
    "server_names": "short",
    "timezone": "",                       # empty: whatever time zone the browser is in
    "brand_name": "", "tagline": "", "footer": "",     # empty: the built-in name and text
}
LIMITS = {"brand_name": 40, "tagline": 60, "footer": 160}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def get_appearance(session) -> dict:
    row = session.get(AppSetting, KEY)
    saved = row.value if row and isinstance(row.value, dict) else {}
    out = dict(DEFAULTS)
    choices = {"font": FONTS, "font_size": SIZES, "language": LANGUAGES, "time_format": TIME_FORMATS, "date_format": DATE_FORMATS, "server_names": SERVER_NAMES}
    for k, allowed in choices.items():
        if saved.get(k) in allowed:
            out[k] = saved[k]
    tz = saved.get("timezone")
    if isinstance(tz, str) and (tz == "" or valid_timezone(tz)):
        out["timezone"] = tz
    for k, limit in LIMITS.items():
        v = saved.get(k)
        if isinstance(v, str):
            out[k] = _CONTROL.sub("", v).strip()[:limit]
    return out


class AppearanceIn(BaseModel):
    font: str = DEFAULTS["font"]
    font_size: str = DEFAULTS["font_size"]
    language: str = ""
    time_format: str = DEFAULTS["time_format"]
    date_format: str = DEFAULTS["date_format"]
    server_names: str = DEFAULTS["server_names"]
    timezone: str = ""
    brand_name: str = ""
    tagline: str = ""
    footer: str = ""


@router.get("")
def read(_: RequireAdmin, session: SessionDep):
    return get_appearance(session)


@router.put("")
def save(payload: AppearanceIn, admin: RequireAdmin, session: SessionDep):
    for field, allowed in (("font", FONTS), ("font_size", SIZES), ("language", LANGUAGES), ("time_format", TIME_FORMATS), ("date_format", DATE_FORMATS), ("server_names", SERVER_NAMES)):
        if getattr(payload, field) not in allowed:
            raise HTTPException(status_code=422, detail=f"Unknown {field.replace('_', ' ')}")
    if payload.timezone and not valid_timezone(payload.timezone):
        raise HTTPException(status_code=422, detail="That time zone is not known")
    for field, limit in LIMITS.items():
        v = getattr(payload, field)
        if _CONTROL.search(v):
            raise HTTPException(status_code=422, detail="Keep the text on one line")
        if len(v.strip()) > limit:
            raise HTTPException(status_code=422, detail=f"At most {limit} characters")
    value = payload.model_dump()
    for field in LIMITS:
        value[field] = value[field].strip()
    row = session.get(AppSetting, KEY)
    if row is None:
        row = AppSetting(key=KEY, value=value)
    else:
        row.value = value
    session.add(row)
    session.commit()
    logger.warning("Appearance defaults saved by %s", admin.username)
    return get_appearance(session)
