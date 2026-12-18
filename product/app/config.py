from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import Literal
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar


class Settings(BaseSettings):
    rag_enabled: bool = False
    rag_seed_on_startup: bool = False
    rag_mode: Literal["legacy", "bm25", "dense", "hybrid", "hybrid_rerank"] = "hybrid"
    rag_prefetch_enabled: bool = True
    rag_legacy_tool_enabled: bool = True
    rag_knowledge_dir: Path = Path("knowledge-data")
    rag_qdrant_url: str = "http://qdrant:6333"
    rag_embedding_model: str = "BAAI/bge-m3"
    rag_embedding_revision: str = "5617a9f61b028005a4858fdac845db406aefb181"
    rag_embedding_device: Literal["cpu"] = "cpu"
    rag_embedding_batch_size: int = Field(8, ge=1, le=64)
    rag_model_cache: Path = Path("model-cache")
    rag_rerank_enabled: bool = False
    rag_rerank_model: str = "BAAI/bge-reranker-v2-m3"
    rag_rerank_revision: str = ""
    rag_bm25_top_k: int = Field(20, ge=1, le=100)
    rag_dense_top_k: int = Field(20, ge=1, le=100)
    rag_top_k: int = Field(5, ge=1, le=20)
    rag_rrf_k: int = Field(60, ge=1, le=200)
    rag_max_context_tokens: int = Field(2500, ge=1, le=4000)
    rag_max_chunks: int = Field(5, ge=1, le=10)
    rag_max_searches_per_job: int = Field(8, ge=0, le=32)
    rag_search_timeout_seconds: float = Field(5, gt=0, le=60)
    rag_allow_network_fetch: bool = False
    deployment_environment: Literal["product", "verification", "development"] = "development"
    agent_mode: str = "offline"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    deepseek_api_key: str = ""
    deepseek_model: str = "deepseek-chat"
    deepseek_base_url: str = "https://api.deepseek.com"
    database_url: str = "sqlite:///./local-dev.db"
    max_upload_bytes: int = 5_000_000
    max_windows_upload_bytes: int = Field(default=100 * 1024 * 1024, gt=0)
    max_records: int = Field(default=1000, ge=10, le=20000)
    max_tool_calls: int = Field(default=16, ge=3, le=100)
    max_agent_iterations: int = Field(default=2, ge=1, le=8)
    llm_timeout_seconds: float = Field(default=90, gt=0, le=120)
    llm_max_retries: int = Field(default=1, ge=0, le=2)
    gemini_reasoning_effort: Literal["minimal", "low", "medium", "high"] = "low"
    max_output_tokens: int = Field(default=3000, ge=128, le=8000)
    investigation_timeout_seconds: int = Field(default=600, ge=10, le=900)
    max_concurrent_jobs: int = Field(default=2, ge=1, le=8)
    worker_enabled: bool = True
    lease_seconds: int = Field(default=60, ge=15, le=300)
    alert_min_severity: Literal["informational", "low", "medium", "high", "critical"] = "medium"
    alert_min_confidence: Literal["low", "medium", "high"] = "low"
    max_llm_calls: int = Field(default=9, ge=1, le=30)
    max_llm_tokens: int = Field(default=30000, ge=1000, le=100000)
    beacon_min_connections: int = Field(default=6, ge=4, le=100)
    beacon_max_cv: float = Field(default=0.15, ge=0, le=1)
    max_pending_jobs: int = Field(default=100, ge=1, le=1000)
    record_batch_size: int = Field(default=1000, ge=10, le=10000)
    max_job_attempts: int = Field(default=3, ge=1, le=10)
    job_retry_delay_seconds: float = Field(default=2, ge=0, le=300)
    ai_hypotheses_enabled: bool = True
    model_config = SettingsConfigDict(env_file=Path(__file__).resolve().parents[1] / ".env", extra="ignore")


_active_settings = ContextVar("investigation_settings", default=None)
_default_settings = Settings()


class SettingsProxy:
    """Thread-local job configuration; credentials remain runtime-only."""
    def __getattr__(self, name):
        return getattr(_active_settings.get() or _default_settings, name)

    def __setattr__(self, name, value):
        if _active_settings.get() is not None:
            raise TypeError("Job configuration is immutable")
        setattr(_default_settings, name, value)


for _field_name in Settings.model_fields:
    setattr(SettingsProxy, _field_name, property(lambda self, key=_field_name: getattr(_active_settings.get() or _default_settings, key)))

settings = SettingsProxy()
RUNTIME_FIELDS = (
    "max_records", "record_batch_size", "max_tool_calls", "max_agent_iterations",
    "llm_timeout_seconds", "llm_max_retries", "gemini_reasoning_effort", "max_output_tokens",
    "investigation_timeout_seconds", "max_llm_calls", "max_llm_tokens",
    "beacon_min_connections", "beacon_max_cv", "alert_min_severity", "alert_min_confidence",
    "gemini_model", "deepseek_model", "gemini_base_url", "deepseek_base_url", "ai_hypotheses_enabled",
)
WORKFLOW_VERSION = "investigation-2"


def runtime_snapshot():
    return {key: getattr(settings, key) for key in RUNTIME_FIELDS}


@contextmanager
def job_settings(snapshot):
    version = snapshot.get("workflow_version")
    if version is not None and version != WORKFLOW_VERSION:
        raise ValueError(f"Unsupported investigation workflow version: {version}")
    values = {key: snapshot[key] for key in RUNTIME_FIELDS if key in snapshot}
    values.update({key: value for key, value in snapshot.get("runtime", {}).items() if key in RUNTIME_FIELDS})
    if "deadline_seconds" in snapshot and "investigation_timeout_seconds" not in values:
        values["investigation_timeout_seconds"] = snapshot["deadline_seconds"]
    mode = snapshot.get("mode")
    if mode in {"gemini", "deepseek"} and snapshot.get("model"):
        values[f"{mode}_model"] = snapshot["model"]
    config = _default_settings.model_copy(deep=True)
    config = Settings.model_validate({**config.model_dump(), **values})
    token = _active_settings.set(config)
    try:
        yield config
    finally:
        _active_settings.reset(token)
