from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Hermes Security API"
    app_version: str = "0.1.0"
    hermes_api_key: str

    database_url: str
    database_url_sync: str
    db_pool_size: int = 5
    db_max_overflow: int = 10

    redis_url: str
    redis_max_connections: int = 10

    target_register_rate_limit_per_minute: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()
