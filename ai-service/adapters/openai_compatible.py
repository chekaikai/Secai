import httpx

from .base import ModelAdapter


class OpenAICompatibleAdapter(ModelAdapter):
    """OpenAI-compatible API 适配器，支持 DeepSeek / Qwen / GLM 等。"""

    model_type = "openai_compatible"

    def __init__(self, config: dict):
        self.base_url = (config.get("base_url") or "").rstrip("/")
        self.api_key = config.get("api_key") or ""
        self.model_name = config.get("model_name") or "gpt-3.5-turbo"
        self.name = config.get("name") or self.model_name

    def chat(self, messages: list, model: str = None, temperature: float = 0.3) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": model or self.model_name,
            "messages": messages,
            "temperature": temperature,
        }
        resp = httpx.post(url, json=payload, headers=headers, timeout=120)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]
