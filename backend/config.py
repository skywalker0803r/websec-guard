import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    api_key: str = Field(default="change-this-api-key", validation_alias="API_KEY")
    database_url: str = Field(default="sqlite:///./websec.db", validation_alias="DATABASE_URL")
    huey_db_path: str = Field(default="./huey_queue.db", validation_alias="HUEY_DB_PATH")
    telegram_bot_token: str = Field(default="", validation_alias="TELEGRAM_BOT_TOKEN")
    telegram_chat_id: str = Field(default="", validation_alias="TELEGRAM_CHAT_ID")
    cors_origins: str = Field(default="*", validation_alias="CORS_ORIGINS")
    http_timeout: float = 10.0
    max_response_bytes: int = 2 * 1024 * 1024


settings = Settings()
