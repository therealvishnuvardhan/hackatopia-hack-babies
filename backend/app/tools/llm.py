"""The only LLM entry point (NFR-3, NFR-7).
Max 3 call sites: function extraction, top-5 explanations, PR text.
Every call must have a deterministic fallback."""
from app.config import LLM_MODEL


def get_llm():
    from langchain.chat_models import init_chat_model
    return init_chat_model(LLM_MODEL)


def extract_functions(advisory_text: str) -> list[str]:
    """Structured output -> candidate function names. Caller MUST validate against package source (FR-12)."""
    raise NotImplementedError
