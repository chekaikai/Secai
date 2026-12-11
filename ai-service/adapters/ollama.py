import httpx

from .base import ModelAdapter


class OllamaAdapter(ModelAdapter):
    """Ollama 本地模型适配器。"""

    model_type = "ollama"

    def __init__(self, config: dict):
        self.base_url = (config.get("base_url") or "http://localhost:11434").rstrip("/")
        self.model_name = config.get("model_name") or "qwen2.5"
        self.name = config.get("name") or self.model_name

    def chat(self, messages: list, model: str = None, temperature: float = 0.3) -> str:
        # 转换 openai messages 格式为 ollama format
        prompt = "\n".join(f"{m['role']}: {m['content']}" for m in messages)
        payload = {
            "model": model or self.model_name,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": temperature},
        }
        resp = httpx.post(f"{self.base_url}/api/generate", json=payload, timeout=180)
        resp.raise_for_status()
        return resp.json().get("response", "")
