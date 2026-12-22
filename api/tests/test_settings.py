"""Unit tests for fail-closed production configuration (specs 001, 008, 014)."""

from __future__ import annotations

import pytest

from khandaq.settings import Settings

_PROD_BASE = {
    "env": "prod",
    "session_secret": "a-real-session-secret",
    "database_url": "postgresql://u:p@db/khandaq",
    "evidence_key": "a-real-evidence-key-of-32-characters",
}


def test_prod_requires_oidc_settings():
    s = Settings(**_PROD_BASE)  # OIDC unset
    with pytest.raises(RuntimeError) as exc:
        s.validate_runtime()
    assert "OIDC" in str(exc.value)


def test_prod_passes_with_full_config():
    s = Settings(
        **_PROD_BASE,
        oidc_issuer="https://idp.example/realms/khandaq",
        oidc_client_secret="a-real-client-secret",
        public_url="https://khandaq.example",
    )
    s.validate_runtime()  # must not raise
    assert s.oidc_configured is True


def test_prod_worker_does_not_need_oidc():
    # The worker serves no logins, so it is deployed without the OIDC client secret and must boot.
    Settings(**_PROD_BASE, role="worker").validate_runtime()  # must not raise


def test_prod_api_role_still_requires_oidc():
    with pytest.raises(RuntimeError) as exc:
        Settings(**_PROD_BASE, role="api").validate_runtime()
    assert "OIDC" in str(exc.value)


def test_dev_never_fails_closed():
    Settings(env="dev").validate_runtime()  # no raise, even with everything unset


def test_unknown_env_refuses_to_start():
    # Anything but prod enables the dev login stub, so a typo must not silently open the API.
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(env="production")


def test_allow_list_is_case_insensitive_and_includes_admin():
    s = Settings(admin_email="Owner@Example.org", allowed_emails=" a@x.test, B@X.test ")
    assert s.email_allowed("owner@example.org")
    assert s.email_allowed("b@x.test") and s.email_allowed("A@X.TEST")
    assert not s.email_allowed("c@x.test")
    assert not Settings().email_allowed("anyone@x.test")  # empty list + no admin = nobody


_PROD_FULL = {
    **_PROD_BASE,
    "oidc_issuer": "https://idp.example/realms/khandaq",
    "oidc_client_secret": "a-real-client-secret",
    "public_url": "https://khandaq.example",
}


@pytest.mark.parametrize(
    "override, message",
    [
        ({"evidence_key": "too-short-evidence-key"}, "at least 32 characters"),
        ({"evidence_previous_keys": "a" * 40 + ",short"}, "PREVIOUS_KEYS"),
        ({"object_store_url": "https://bucket.example"}, "s3://"),
        ({"object_store_url": "s3://"}, "s3://"),
        (
            {"alert_webhook_url": "http://hooks.example", "alert_webhook_secret": "s" * 40},
            "https://",
        ),
        ({"alert_webhook_url": "https://hooks.example", "alert_webhook_secret": "short"}, "SECRET"),
    ],
)
def test_prod_refuses_bad_evidence_settings(override, message):
    s = Settings(**{**_PROD_FULL, **override})
    with pytest.raises(RuntimeError) as exc:
        s.validate_runtime()
    assert message in str(exc.value)


def test_prod_accepts_s3_store_and_retired_keys():
    s = Settings(
        **_PROD_FULL,
        object_store_url="s3://khandaq-evidence/prod",
        evidence_previous_keys="b" * 32 + ", " + "c" * 44,
        alert_webhook_url="https://hooks.example/khandaq",
        alert_webhook_secret="d" * 40,
    )
    s.validate_runtime()  # must not raise


# --- Email alerts (spec 022) ---------------------------------

_EMAIL = {
    "alert_email_to": "secops@acme.example, oncall@acme.example",
    "alert_email_from": "khandaq@acme.example",
}


def test_prod_accepts_email_alerts_over_tls():
    for url in ("smtps://khandaq@mail.acme.example", "smtp+starttls://mail.acme.example:2587"):
        Settings(
            **_PROD_FULL, **_EMAIL, smtp_url=url, smtp_password="a-real-password"
        ).validate_runtime()


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"smtp_url": "smtp://mail.acme.example"}, r"smtps:// or smtp\+starttls://"),
        ({"smtp_url": "smtps://khandaq@mail.acme.example"}, "KHANDAQ_SMTP_PASSWORD"),
    ],
)
def test_prod_refuses_email_without_tls_or_password(overrides, message):
    with pytest.raises(RuntimeError, match=message):
        Settings(**_PROD_FULL, **_EMAIL, **overrides).validate_runtime()


@pytest.mark.parametrize("env", ["dev", "prod"])
@pytest.mark.parametrize(
    ("overrides", "error", "message"),
    [
        ({"smtp_url": "ftp://mail.acme.example"}, ValueError, "KHANDAQ_SMTP_URL"),
        ({"smtp_url": "smtps://u:pw@mail.acme.example"}, ValueError, "password"),
        ({"smtp_url": "smtps://mail.acme.example:notaport"}, ValueError, "port"),
        ({"smtp_url": ""}, RuntimeError, "KHANDAQ_SMTP_URL is not"),
        ({"smtp_url": "smtp://localhost:1025", "alert_email_from": ""}, RuntimeError, "addresses"),
        (
            {"smtp_url": "smtp://localhost:1025", "alert_email_to": "not-an-address"},
            RuntimeError,
            "addresses",
        ),
    ],
)
def test_bad_email_settings_stop_startup_everywhere(env, overrides, error, message):
    base = _PROD_FULL if env == "prod" else {"env": "dev"}
    with pytest.raises(error, match=message):
        Settings(**{**base, **_EMAIL, **overrides}).validate_runtime()


def test_dev_allows_a_plain_local_catcher():
    Settings(env="dev", **_EMAIL, smtp_url="smtp://localhost:1025").validate_runtime()


@pytest.mark.parametrize(
    "url",
    [
        "https://$$cap_appname-web.apps.example.org",  # an unfilled CapRover one-click default
        "http://khandaq.example",
        "https://khandaq.example/console",
        "https://user@khandaq.example",
        "khandaq.example",
        "https://khandaq.example:99999",
    ],
)
def test_prod_refuses_a_public_url_that_is_not_an_https_origin(url):
    with pytest.raises(RuntimeError, match="KHANDAQ_PUBLIC_URL"):
        Settings(**{**_PROD_FULL, "public_url": url}).validate_runtime()


@pytest.mark.parametrize("url", ["https://khandaq.example", "https://khandaq.example:8443/"])
def test_prod_accepts_a_public_https_origin(url):
    Settings(**{**_PROD_FULL, "public_url": url}).validate_runtime()  # must not raise


def test_prod_refuses_an_issuer_with_an_unfilled_placeholder():
    issuer = "https://$$cap_keycloak.example/realms/khandaq"
    with pytest.raises(RuntimeError, match="KHANDAQ_OIDC_ISSUER"):
        Settings(**{**_PROD_FULL, "oidc_issuer": issuer}).validate_runtime()


# --- target-credential key (spec 028) ---------------------------------


@pytest.mark.parametrize(
    "override, message",
    [
        ({"credential_key": "changeme"}, "KHANDAQ_CREDENTIAL_KEY must be a real value"),
        ({"credential_key": "generate-with-openssl-rand-base64-48"}, "real value"),
        ({"credential_key": "too-short-credential-key"}, "at least 32 characters"),
        ({"credential_key": _PROD_BASE["evidence_key"]}, "must differ from KHANDAQ_EVIDENCE_KEY"),
        (
            {"credential_key": "c" * 40, "credential_previous_keys": "d" * 40 + ",short"},
            "KHANDAQ_CREDENTIAL_PREVIOUS_KEYS",
        ),
    ],
)
def test_settings_refuse_a_placeholder_short_or_evidence_equal_credential_key(override, message):
    s = Settings(**{**_PROD_FULL, **override})
    with pytest.raises(RuntimeError) as exc:
        s.validate_runtime()
    assert message in str(exc.value)
    assert override["credential_key"] not in str(exc.value)  # the refusal never prints the key


def test_prod_runs_without_a_credential_key_and_with_a_real_one():
    Settings(**_PROD_FULL).validate_runtime()  # unset: the feature is off, nothing else changes
    Settings(
        **{**_PROD_FULL, "credential_key": "c" * 40, "credential_previous_keys": "d" * 40}
    ).validate_runtime()


def test_the_artefact_size_limit_has_a_default_and_a_floor(monkeypatch):
    # Spec 034: an upload is held in memory once, so the limit is explicit and never zero.
    monkeypatch.delenv("KHANDAQ_ARTEFACT_MAX_MB", raising=False)  # the default, not an override
    assert Settings().artefact_max_mb == 64
    assert Settings(artefact_max_mb=1).artefact_max_mb == 1
    with pytest.raises(ValueError):
        Settings(artefact_max_mb=0)
    monkeypatch.delenv("KHANDAQ_ARTEFACT_MAX_UPLOADS", raising=False)
    assert Settings().artefact_max_uploads == 2
    with pytest.raises(ValueError):
        Settings(artefact_max_uploads=0)


def test_the_trace_import_cap_has_a_default_and_a_floor(monkeypatch):
    # Spec 049: an import is held in memory once, so the cap is explicit and never zero.
    monkeypatch.delenv("KHANDAQ_TRACE_MAX_IMPORTS", raising=False)
    assert Settings().trace_max_imports == 2
    with pytest.raises(ValueError):
        Settings(trace_max_imports=0)


def test_the_api_token_ttl_has_a_default_and_bounds(monkeypatch):
    # Spec 055: every token expires; the default lifetime is bounded to 1..365 days.
    monkeypatch.delenv("KHANDAQ_API_TOKEN_TTL_DAYS", raising=False)
    assert Settings().api_token_ttl_days == 90
    monkeypatch.setenv("KHANDAQ_API_TOKEN_TTL_DAYS", "7")
    assert Settings().api_token_ttl_days == 7
    monkeypatch.delenv("KHANDAQ_API_TOKEN_TTL_DAYS", raising=False)
    for bad in (0, 366, -1):
        with pytest.raises(ValueError):
            Settings(api_token_ttl_days=bad)


def test_adapter_digests_parse_into_a_map():
    # Spec 058: the operator pins the adapter image digests of a release.
    digest = "sha256:" + "ab" * 32
    s = Settings(adapter_digests=f" garak={digest} , mcp-scanner={digest}")
    assert s.adapter_digest_map() == {"garak": digest, "mcp-scanner": digest}
    assert Settings().adapter_digest_map() == {}
    s.validate_runtime()  # dev with valid entries: nothing to fix


@pytest.mark.parametrize(
    "value",
    [
        "garak",
        "garak=",
        "garak=sha256:abc",
        "garak=" + "ab" * 32,
        "garak=sha256:" + "AB" * 32,
        "garak=sha256:" + "ab" * 31,
        "garak=sha256:" + "ab" * 32 + ",unknown=sha256:" + "cd" * 32,
        "echo=sha256:" + "ab" * 32,  # a builtin has no image to pin
        "garak=sha256:" + "ab" * 32 + ",garak=sha256:" + "cd" * 32,
    ],
)
def test_a_malformed_or_unknown_adapter_digest_entry_is_refused(value):
    with pytest.raises(RuntimeError):
        Settings(adapter_digests=value).validate_runtime()


@pytest.mark.parametrize(
    "module", ["khandaq.settings", "khandaq.main", "khandaq.migrate", "khandaq.worker"]
)
def test_each_entrypoint_imports_in_a_fresh_interpreter(module):
    # Spec 058: khandaq.settings must not import the adapters package, whose __init__ pulls in
    # runner -> settings while settings is half-initialised. The full suite hid the cycle because
    # an earlier test module happened to import khandaq.adapters first.
    import os
    import subprocess
    import sys

    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
    env = dict(os.environ)
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    done = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, f"import {module} failed:\n{done.stderr}"
