from abc import ABC, abstractmethod


class ModelAdapter(ABC):
    """AI 模型适配器抽象接口。"""

    model_type = "base"

    @abstractmethod
    def chat(self, messages: list, model: str = None, temperature: float = 0.3) -> str:
        """调用对话模型，返回文本。"""
        raise NotImplementedError


class ModelAdapterFactory:
    @staticmethod
    def get(model_config: dict):
        """根据模型配置返回适配器，无配置返回 None（由调用方降级规则引擎）。"""
        if not model_config:
            return None
        mtype = model_config.get("model_type", "openai_compatible")
        if mtype == "rule_engine":
            return None
        if mtype == "ollama":
            from .ollama import OllamaAdapter
            return OllamaAdapter(model_config)
        from .openai_compatible import OpenAICompatibleAdapter
        return OpenAICompatibleAdapter(model_config)
