"""Runtime configuration, from environment variables only (no secrets in code; ADR-0006).

In production the app fails closed: it refuses to start on missing or placeholder secrets. This is
the bootable R1 skeleton — only the settings the current endpoints need are enforced here; OIDC and
the full scope/evidence settings are enforced as their specs land (008, 004).
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from .adapters.manifest import valid_digest
from .evidence_crypto import MIN_KEY_CHARS
from .evidence_store import parse_store_url
from .smtp import TLS_SCHEMES, SmtpTarget, parse_smtp_url

# Values that must never reach production: the examples shipped in deploy/.env.example.
_PLACEHOLDERS = {
    "",
    "changeme",
    "generate-with-openssl-rand-base64-48",
    "generate-with-openssl-rand-base64-32",
}


# A deliberately plain check (no display names, no quoting): enough to catch a typo or a missing
# From before the first alert is due.
_ADDRESS = re.compile(r"[^@\s,<>]+@[^@\s,<>]+\.[^@\s,<>]+")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KHANDAQ_", extra="ignore")

    # Strict on purpose: anything other than prod enables the dev login stub, so a typo such as
    # "production" must stop the app from starting rather than silently open it.
    env: Literal["dev", "test", "prod"] = "dev"
    role: str = "api"  # api | worker
    public_url: str = ""

    # Secrets / connections (enforced in prod by validate_runtime()).
    session_secret: str = ""
    database_url: str = ""
    migration_database_url: str = ""  # owner login for migrations; falls back to database_url
    # Evidence envelope key (ADR-0016): any string of at least 32 characters; the KEK is derived
    # from it. Retired keys (comma-separated) still decrypt the objects written under them.
    evidence_key: str = ""
    evidence_previous_keys: str = ""
    # Target-credential envelope key (spec 028, ADR-0019): separate from the evidence key, so that
    # leaking or rotating one never exposes or breaks the other. Unset = the feature is off.
    credential_key: str = ""
    credential_previous_keys: str = ""

    # Object store for evidence (spec 014): s3://<bucket>[/<prefix>]; empty = evidence_dir.
    object_store_url: str = ""
    object_store_endpoint: str = ""
    object_store_region: str = "us-east-1"
    object_store_access_key_id: str = ""
    object_store_secret_access_key: str = ""

    # Identity (OIDC BFF; spec 008 / ADR-0005). Required in prod (see validate_runtime).
    oidc_issuer: str = ""
    oidc_client_id: str = "khandaq-api"
    oidc_client_secret: str = ""
    session_ttl_hours: int = 12
    # How long an API token minted without its own lifetime lives (spec 055). Every token carries
    # an expiry; this is the default, bounded so a token cannot be minted to live forever.
    api_token_ttl_days: int = Field(default=90, ge=1, le=365)
    admin_email: str = ""
    # Who may sign in besides admin_email: comma-separated addresses. The realm brokers any Google
    # or GitHub account, so without this list anyone could sign in and start runs.
    # Empty = admin only.
    allowed_emails: str = ""

    @property
    def oidc_configured(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_secret and self.public_url)

    def email_allowed(self, email: str) -> bool:
        """True if the address is admin_email or on KHANDAQ_ALLOWED_EMAILS (case-insensitive)."""
        allowed = {e.strip().lower() for e in self.allowed_emails.split(",") if e.strip()}
        if self.admin_email.strip():
            allowed.add(self.admin_email.strip().lower())
        return email.strip().lower() in allowed

    sigstore: str = "off"
    adapter_runtime: str = "docker-socket"
    adapter_registry: str = "ghcr.io/sira-labs"
    # Digest pins for adapter images (spec 058): `name=sha256:<64 hex>`, comma-separated. An
    # operator pins the images a release built; an entry wins over the adapter's manifest.
    # validate_runtime() refuses a malformed or unknown entry in every environment.
    adapter_digests: str = ""
    # Container runs (spec 012, ADR-0009). The forwarder runs from an image with Python 3 — the
    # deployment's own API image; without it, container runs are refused.
    forwarder_image: str = ""
    adapter_egress_network: str = "bridge"  # the Docker network targets are reachable from
    adapter_timeout_seconds: int = 3600
    adapter_output_limit_mb: int = 256
    # Where container runs' evidence bytes are retained, encrypted and write-once, when no object
    # store is configured (specs 012, 014). The worker needs this volume.
    evidence_dir: str = "/var/lib/khandaq/evidence"
    # The largest upload accepted as the content of a model or dataset target (spec 034). It is
    # held in memory once while it is hashed, encrypted and stored.
    artefact_max_mb: int = Field(default=64, ge=1)
    # How many uploads the API holds in memory at once; one more is refused with 429. Together
    # with the size limit this bounds what uploads can take: roughly four times their product.
    artefact_max_uploads: int = Field(default=2, ge=1)
    # How many trace imports the API holds in memory at once (spec 049); one more is refused
    # with 429. Each import holds its body (up to 2,000,000 bytes) and its parsed spans.
    trace_max_imports: int = Field(default=2, ge=1)
    worker_poll_seconds: float = 5.0
    # Campaigns (spec 016, ADR-0017): the shortest interval a campaign may re-run at, so a
    # schedule cannot hammer a client system. Rules of engagement still apply per run.
    campaign_min_interval_minutes: int = 60
    # Alerts on a worsened campaign diff (spec 017): a signed webhook, deployment-wide. Empty URL =
    # alerts off. Deliberately not per campaign: that would let any operator send engagement data
    # to a host of their choosing.
    alert_webhook_url: str = ""
    alert_webhook_secret: str = ""
    alert_max_attempts: int = 5
    # Email as a second alert channel (spec 022): deployment-wide recipients and relay. Empty
    # KHANDAQ_ALERT_EMAIL_TO = email off.
    alert_email_to: str = ""
    alert_email_from: str = ""
    smtp_url: str = ""
    smtp_password: str = ""

    @property
    def alert_email_recipients(self) -> list[str]:
        return [a.strip() for a in self.alert_email_to.split(",") if a.strip()]

    def adapter_digest_map(self) -> dict[str, str]:
        """The operator's digest pins (spec 058), parsed into ``{adapter: "sha256:..."}``.

        Raises RuntimeError on an entry that is not ``name=sha256:<64 lowercase hex>`` or names
        an adapter twice — a typo must not leave an adapter silently unpinned."""
        pins: dict[str, str] = {}
        for raw in self.adapter_digests.split(","):
            entry = raw.strip()
            if not entry:
                continue
            name, sep, digest = entry.partition("=")
            name, digest = name.strip(), digest.strip()
            if not sep or not name or not valid_digest(digest):
                raise RuntimeError(
                    "KHANDAQ_ADAPTER_DIGESTS entries must be <adapter>=sha256:<64 lowercase hex "
                    f"digits>; got {entry!r}"
                )
            if name in pins:
                raise RuntimeError(f"KHANDAQ_ADAPTER_DIGESTS names {name!r} twice")
            pins[name] = digest
        return pins

    def _check_adapter_digests(self) -> None:
        """Digest pins that are wrong in any environment (spec 058): malformed, or naming an
        adapter this build does not know, or a builtin that has no image to pin."""
        pins = self.adapter_digest_map()
        if not pins:
            return
        from .adapters.registry import get_manifest

        for name in pins:
            manifest = get_manifest(name)
            if manifest is None:
                raise RuntimeError(
                    f"KHANDAQ_ADAPTER_DIGESTS names adapter {name!r}, "
                    "which this build does not know"
                )
            if manifest.builtin:
                raise RuntimeError(
                    f"KHANDAQ_ADAPTER_DIGESTS names builtin adapter {name!r}, which has no image"
                )

    # A deployment overlay for the framework mapping table (spec 021): a khandaq.mappings/1 JSON
    # file adding rules and frameworks such as an internal control catalogue. Empty = built-in only.
    mappings_path: str = ""

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    def validate_runtime(self) -> None:
        """Fail closed in production on missing/placeholder settings the app relies on today, and
        in every environment on an unusable mapping overlay (spec 021).

        Kept deliberately narrow for the bootable skeleton: a placeholder session secret or a
        missing database URL must stop prod from starting. Further requirements (OIDC, evidence
        key) are added here as their specs are implemented, so prod never silently runs insecure.
        """
        # In every environment: a broken overlay must not fall back to the built-in table silently.
        from .mapping_overlay import load_overlay

        load_overlay(self.mappings_path)
        smtp_target = self._check_email_alerts()
        self._check_adapter_digests()
        if not self.is_prod:
            return
        problems: list[str] = []
        if self.session_secret in _PLACEHOLDERS:
            problems.append("KHANDAQ_SESSION_SECRET must be set to a real value")
        if not self.database_url:
            problems.append("KHANDAQ_DATABASE_URL must be set")
        if self.evidence_key in _PLACEHOLDERS:
            problems.append("KHANDAQ_EVIDENCE_KEY must be set to a real value")
        elif len(self.evidence_key) < MIN_KEY_CHARS:
            problems.append(f"KHANDAQ_EVIDENCE_KEY must be at least {MIN_KEY_CHARS} characters")
        retired = [k.strip() for k in self.evidence_previous_keys.split(",") if k.strip()]
        if any(len(k) < MIN_KEY_CHARS for k in retired):
            problems.append(
                "KHANDAQ_EVIDENCE_PREVIOUS_KEYS entries must be at least "
                f"{MIN_KEY_CHARS} characters"
            )
        problems.extend(self._credential_key_problems())
        try:
            parse_store_url(self.object_store_url)
        except ValueError as exc:
            problems.append(str(exc))
        if self.alert_email_recipients:
            if smtp_target is None or smtp_target.scheme not in TLS_SCHEMES:
                problems.append("KHANDAQ_SMTP_URL must be smtps:// or smtp+starttls:// in prod")
            elif smtp_target.username and self.smtp_password in _PLACEHOLDERS:
                problems.append("KHANDAQ_SMTP_PASSWORD must be set for the SMTP user")
        if self.alert_webhook_url:
            if not self.alert_webhook_url.startswith("https://"):
                problems.append("KHANDAQ_ALERT_WEBHOOK_URL must be an https:// URL")
            if len(self.alert_webhook_secret) < 32:
                problems.append("KHANDAQ_ALERT_WEBHOOK_SECRET must be at least 32 characters")
        # OIDC BFF is the only authentication path in prod (the dev stub refuses there); without it
        # no one could log in, so the API fails closed (spec 008 / ADR-0005). Only the api role
        # serves logins: the worker never sees a browser, so it is not given (and must not need)
        # the client secret — least privilege.
        if self.role == "api":
            if not self.oidc_issuer:
                problems.append("KHANDAQ_OIDC_ISSUER must be set")
            if self.oidc_client_secret in _PLACEHOLDERS:
                problems.append("KHANDAQ_OIDC_CLIENT_SECRET must be set to a real value")
            if not self.public_url:
                problems.append("KHANDAQ_PUBLIC_URL must be set (OIDC redirect URI)")
            elif not _is_https_origin(self.public_url):
                # A CapRover one-click default such as https://$$cap_appname-web.<root> is left
                # unsubstituted when the form is submitted unchanged; Keycloak then refuses the
                # redirect URI and nobody can sign in.
                problems.append(
                    "KHANDAQ_PUBLIC_URL must be the web console's https origin, e.g. "
                    "https://khandaq.example.org (no path, no unfilled $$ placeholder)"
                )
            if "$" in self.oidc_issuer:
                problems.append("KHANDAQ_OIDC_ISSUER contains an unfilled $$ placeholder")
        if problems:
            raise RuntimeError(
                "Refusing to start in prod with insecure configuration: " + "; ".join(problems)
            )

    def _credential_key_problems(self) -> list[str]:
        """What production refuses about the target-credential key (spec 028). Unset is fine: the
        feature is off."""
        if not self.credential_key:
            return []
        problems = []
        if self.credential_key in _PLACEHOLDERS:
            problems.append("KHANDAQ_CREDENTIAL_KEY must be a real value, or unset")
        elif len(self.credential_key) < MIN_KEY_CHARS:
            problems.append(f"KHANDAQ_CREDENTIAL_KEY must be at least {MIN_KEY_CHARS} characters")
        if self.credential_key == self.evidence_key:
            problems.append("KHANDAQ_CREDENTIAL_KEY must differ from KHANDAQ_EVIDENCE_KEY")
        retired = [k.strip() for k in self.credential_previous_keys.split(",") if k.strip()]
        if any(len(k) < MIN_KEY_CHARS for k in retired):
            problems.append(
                "KHANDAQ_CREDENTIAL_PREVIOUS_KEYS entries must be at least "
                f"{MIN_KEY_CHARS} characters"
            )
        return problems

    def _check_email_alerts(self) -> SmtpTarget | None:
        """Email alert settings that are wrong in any environment (spec 022 §4)."""
        target = parse_smtp_url(self.smtp_url) if self.smtp_url.strip() else None
        recipients = self.alert_email_recipients
        if not recipients:
            return target
        if target is None:
            raise RuntimeError("KHANDAQ_ALERT_EMAIL_TO is set but KHANDAQ_SMTP_URL is not")
        for address in [*recipients, self.alert_email_from]:
            if not _ADDRESS.fullmatch(address.strip()):
                raise RuntimeError(
                    "KHANDAQ_ALERT_EMAIL_TO and KHANDAQ_ALERT_EMAIL_FROM must be addresses "
                    f"(local@domain); got {address!r}"
                )
        return target


def _is_https_origin(url: str) -> bool:
    """An absolute ``https://host[:port]`` with no path, query, fragment, user info or ``$``."""
    if "$" in url:
        return False
    parts = urlsplit(url.strip())
    try:
        parts.port  # noqa: B018 - raises ValueError on an invalid port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.username is None
        and parts.path in ("", "/")
        and not parts.query
        and not parts.fragment
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
