from examapp import create_app


def test_first_hr_account_comes_from_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREEXAM_INSTANCE", str(tmp_path))
    monkeypatch.setenv("SECUREEXAM_ADMIN_USER", "hr.lead")
    monkeypatch.setenv("SECUREEXAM_ADMIN_PASSWORD", "Shot12345Pass")
    monkeypatch.setenv("SECUREEXAM_ADMIN_TOTP", "JBSWY3DPEHPK3PXP")
    app = create_app({"TESTING": True, "SECRET_KEY": "x"})
    assert app.instance_path == str(tmp_path)
    c = app.test_client()
    assert c.get("/admin/setup").status_code == 302
    from examapp.db import connect
    row = connect(app.config["DATABASE"]).execute("SELECT username, totp_secret FROM admins").fetchone()
    assert tuple(row) == ("hr.lead", "JBSWY3DPEHPK3PXP")


def test_setup_page_can_be_switched_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREEXAM_INSTANCE", str(tmp_path))
    monkeypatch.setenv("SECUREEXAM_SETUP_DISABLED", "1")
    app = create_app({"TESTING": True, "SECRET_KEY": "x"})
    assert app.test_client().get("/admin/setup").status_code == 404
