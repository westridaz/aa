"""System → General: defaults for the look of the app, and branding."""
from __future__ import annotations


def _body(**over):
    return {"font": "inter", "font_size": "md", "language": "nl", "time_format": "12h", "date_format": "YYYY-MM-DD", "server_names": "full",
            "timezone": "Europe/Amsterdam", "brand_name": "Fournine", "tagline": "DNS protection", "footer": "Keep it quiet", **over}


def test_defaults_are_public_and_sensible(client):
    a = client.get("/api/auth/config").json()["appearance"]
    assert a["font"] == "system" and a["font_size"] == "normal" and a["time_format"] == "24h" and a["date_format"] == "DD.MM.YYYY"
    assert a["timezone"] == "" and a["brand_name"] == "" and a["server_names"] == "short"


def test_only_admins_save_and_everyone_sees_the_result(client, admin_headers, viewer_headers):
    assert client.put("/api/general", json=_body(), headers=viewer_headers).status_code == 403
    assert client.get("/api/general", headers=viewer_headers).status_code == 403
    assert client.put("/api/general", json=_body(), headers=admin_headers).status_code == 200
    a = client.get("/api/auth/config").json()["appearance"]       # no sign-in needed: the login page uses it
    assert a["brand_name"] == "Fournine" and a["language"] == "nl" and a["timezone"] == "Europe/Amsterdam" and a["time_format"] == "12h" and a["server_names"] == "full"


def test_bad_values_are_refused(client, admin_headers):
    for bad in (dict(font="comic"), dict(font_size="huge"), dict(language="xx"), dict(time_format="13h"), dict(date_format="YY"), dict(server_names="medium"),
                dict(timezone="Mars/Base"), dict(brand_name="x" * 41), dict(tagline="a\nb"), dict(footer="y" * 161)):
        assert client.put("/api/general", json=_body(**bad), headers=admin_headers).status_code == 422, bad


def test_empty_values_mean_the_built_in_ones(client, admin_headers):
    client.put("/api/general", json=_body(), headers=admin_headers)
    a = client.put("/api/general", json=_body(timezone="", brand_name="  ", tagline="", footer=""), headers=admin_headers).json()
    assert a["timezone"] == "" and a["brand_name"] == "" and a["footer"] == ""
