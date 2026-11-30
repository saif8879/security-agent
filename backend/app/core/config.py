from __future__ import annotations

import json
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

_VALID_ROLES = frozenset({"admin", "operator", "viewer"})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Hermes Security API"
    app_version: str = "0.1.0"
    hermes_api_key: str
    # Optional JSON object: {"api-key-secret":"admin"|"operator"|"viewer"}
    hermes_api_keys_json: str | None = None

    database_url: str
    database_url_sync: str
    db_pool_size: int = 5
    db_max_overflow: int = 10

    redis_url: str
    redis_max_connections: int = 10

    target_register_rate_limit_per_minute: int = 30

    def api_key_role_map(self) -> dict[str, str]:
        """Return API key → role map.

        Parses ``HERMES_API_KEYS_JSON`` when set. Always includes
        ``HERMES_API_KEY`` as ``admin`` fallback (setdefault) so lone-key
        deployments and existing test suites keep working.
        """
        mapping: dict[str, str] = {}
        raw = self.hermes_api_keys_json
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("HERMES_API_KEYS_JSON must be a JSON object")
            for key, role in parsed.items():
                if not isinstance(key, str) or not isinstance(role, str):
                    raise ValueError(
                        "HERMES_API_KEYS_JSON entries must be string→string"
                    )
                if role not in _VALID_ROLES:
                    raise ValueError(f"invalid API key role: {role!r}")
                mapping[key] = role
        mapping.setdefault(self.hermes_api_key, "admin")
        return mapping


@lru_cache
def get_settings() -> Settings:
    return Settings()
