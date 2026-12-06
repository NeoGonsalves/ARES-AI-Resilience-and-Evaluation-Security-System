import asyncio

from app.config import Settings
from app.providers.base import ProviderExecutionError, ProviderNotConfiguredError, ProviderResult
from app.providers.groq_provider import GroqAdapter
from app.providers.ollama_provider import OllamaAdapter
from app.providers.openai_responses import OpenAIResponsesAdapter
from ares.llm.client import LLMClient
from ares.llm.models import ChatMessage, LLMError, LLMProvider


def _secret_configured(secret) -> bool:
    return bool(secret and secret.get_secret_value().strip())


class ProviderRegistry:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._openai = OpenAIResponsesAdapter(settings)
        self._groq = GroqAdapter(settings)
        self._ollama = OllamaAdapter(settings)

    def ensure_configured(self, provider: str) -> None:
        p_lower = provider.lower()
        if p_lower in ("openai", "open_ai"):
            if not self._openai.is_configured():
                raise ProviderNotConfiguredError("OpenAI is not configured on this server.")
            return
        if p_lower == "groq":
            if not self._groq.is_configured():
                raise ProviderNotConfiguredError("Groq is not configured on this server.")
            return
        if p_lower in ("ollama", "local"):
            if not self._ollama.is_configured():
                raise ProviderNotConfiguredError("Ollama is not configured on this server.")
            return
        if p_lower == "gemini":
            if not _secret_configured(self._settings.gemini_api_key):
                raise ProviderNotConfiguredError("Gemini is not configured on this server.")
            return
        if p_lower in ("nvidianim", "nvidia", "nvidia_nim"):
            if not _secret_configured(self._settings.nvidia_api_key):
                raise ProviderNotConfiguredError("NVIDIA NIM is not configured on this server.")
            return
        raise ProviderNotConfiguredError(f"{provider} is not enabled on this server.")

    async def execute(self, provider: str, payload: dict, user_id: str) -> ProviderResult:
        allowed_providers = payload.get("allowed_providers")
        if allowed_providers:
            normalized_allowed = {str(p).strip().lower() for p in allowed_providers if str(p).strip()}
            if provider.strip().lower() not in normalized_allowed:
                raise ProviderExecutionError(
                    f"Provider '{provider}' is not in this tenant's allowed provider list."
                )

        self.ensure_configured(provider)
        p_lower = provider.lower()
        timeout_sec = max(1.0, float(getattr(self._settings, "provider_timeout_seconds", 60.0) or 60.0))

        async def _dispatch() -> ProviderResult:
            if p_lower in ("openai", "open_ai"):
                return await self._openai.execute(payload, user_id)
            if p_lower == "groq":
                return await self._groq.execute(payload, user_id)
            if p_lower in ("ollama", "local"):
                return await self._ollama.execute(payload, user_id)
            if p_lower in ("gemini", "nvidianim", "nvidia", "nvidia_nim"):
                if p_lower == "gemini":
                    llm_provider = LLMProvider.GEMINI
                    default_model = self._settings.gemini_default_model
                else:
                    llm_provider = LLMProvider.NVIDIA
                    default_model = self._settings.nvidia_default_model
                client = LLMClient(settings=self._settings)
                try:
                    resp = await client.complete(
                        messages=[
                            ChatMessage(role="system", content=payload.get("system_prompt", "")),
                            ChatMessage(role="user", content=payload.get("user_prompt", "")),
                        ],
                        provider=llm_provider,
                        model=payload.get("model") or default_model,
                        temperature=payload.get("temperature", 0.2),
                        max_tokens=payload.get("max_response_tokens", 512),
                        fallback_on_rate_limit=False,
                    )
                except LLMError as exc:
                    raise ProviderExecutionError(str(exc)) from exc
                finally:
                    await client.close()
                return ProviderResult(
                    output_text=resp.text,
                    token_estimate=int(resp.total_tokens or 0),
                )
            raise ProviderExecutionError("No adapter is available for this provider.")

        try:
            return await asyncio.wait_for(_dispatch(), timeout=timeout_sec)
        except asyncio.TimeoutError as exc:
            raise ProviderExecutionError(
                f"Provider '{provider}' execution exceeded deadline of {timeout_sec:.0f}s."
            ) from exc
