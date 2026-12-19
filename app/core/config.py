import os
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://gateway:gateway@localhost:5432/gateway"
    redis_url: str = "redis://localhost:6379/0"
    default_org_id: str = "org_default"
    default_actor_id: str = "user_operator"
    skip_db_bootstrap: bool = False
    session_ttl_days: int = 7
    # The address that becomes the first platform admin when it signs up by email. Empty: none.
    seed_user_email: str = ""
    # The passkey relying party. Empty: each origin's own host, so passkeys are per address. A parent
    # domain (eisoptric.com) lets one passkey work on every trusted origin under it.
    webauthn_rp_id: str = ""
    cors_origins: str = "http://localhost:3000,http://localhost:3001,https://console.eisoptric.com,https://ops.eisoptric.com"
    in_process_runtime: bool = False
    policy_default_deny: bool = True
    gateway_embed_worker: bool = True
    # Serve POST /internal/worker/tick, which runs the worker's passes once. For a worker that
    # Cloud Scheduler wakes each minute and that scales to zero in between. Only the worker
    # service turns this on; Cloud Run IAM is what keeps everyone else from calling it.
    gateway_worker_tick: bool = False
    gateway_secret_project: str = ""
    resend_api_key: str = ""
    resend_from: str = ""
    anthropic_organization_id: str = ""
    anthropic_federation_rule_id: str = ""
    anthropic_service_account_id: str = ""
    anthropic_workspace_id: str = ""
    anthropic_audience: str = "https://api.anthropic.com"
    policy_llm_model: str = ""
    # Connection pool, per process. Instances x (pool_size + max_overflow) must stay under the
    # database's connection limit: 10 instances at the defaults can open 150.
    db_pool_size: int = 5
    db_max_overflow: int = 10
    # Seconds a request waits for a free connection before it fails. Short, so a full pool
    # turns into quick 503s instead of every request hanging for half a minute.
    db_pool_timeout: float = 10.0
    # Seconds before a pooled connection is replaced, below the usual idle cut-off of proxies.
    db_pool_recycle: int = 1800
    # Seconds one statement may run. 0 turns the limit off.
    db_command_timeout: float = 60.0
    # ISO date (YYYY-MM-DD). After this day, a legacy password can no longer sign in.
    legacy_password_until: str = ""
    # Public API origin, KMS root, and security/deployment settings (consolidated from os.environ).
    public_ws_url: str = ""
    gateway_kms_key: str = ""
    gateway_require_bound_secrets: bool = False
    origin_auth_secret: str = ""
    origin_auth_secret_previous: str = ""
    origin_auth_header: str = "X-Eisoptric-Origin-Auth"
    console_proxy_secret: str = ""
    console_proxy_secret_previous: str = ""
    expose_api_docs: str = "true"
    log_level: str = "INFO"
    log_format: str = ""
    google_cloud_project: str = ""
    mcp_oauth_cookie_domain: str = ""
    gateway_github_oauth_client_id: str = ""
    gateway_github_oauth_client_secret: str = ""
    gateway_google_oauth_client_id: str = ""
    gateway_google_oauth_client_secret: str = ""
    k_service: str = ""
    k_revision: str = ""

    @field_validator("cors_origins")
    @classmethod
    def _https_origins_in_production(cls, value: str) -> str:
        """On Cloud Run only https origins are trusted.

        This list drives credentialed CORS, the cookie CSRF check and the passkey relying party. A
        localhost default left in production would trust any page a user runs on their own machine.
        """
        if not os.environ.get("K_SERVICE", "").strip():
            return value
        kept = [item.strip() for item in (value or "").split(",") if item.strip().lower().startswith("https://")]
        return ",".join(kept)


@lru_cache
def get_settings() -> Settings:
    if os.environ.get("IN_PROCESS_RUNTIME", "").strip().lower() == "true":
        return Settings(_env_file=None)
    return Settings()
