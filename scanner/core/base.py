from abc import ABC, abstractmethod


class ScannerPlugin(ABC):
    """扫描插件抽象基类，所有扫描能力以插件形式接入。"""

    name: str = ""
    scan_type: str = ""  # network / web / image / host
    description: str = ""

    @abstractmethod
    def detect(self) -> bool:
        """探测插件依赖（二进制/库）是否可用。"""
        raise NotImplementedError

    @abstractmethod
    def scan(self, target: dict, config: dict) -> dict:
        """
        执行扫描并返回归一化 ScanResult dict：
        {
          "engine": ..., "scan_type": ..., "target": ...,
          "services": [{"port","protocol","service_name","version","banner"}],
          "findings": [{"title","severity","cvss_score","cve_id",
                        "affected_component","evidence","solution"}],
          "error": str|None
        }
        """
        raise NotImplementedError


def build_result(engine, scan_type, target, services=None, findings=None, raw=None, error=None, os_info=None):
    return {
        "engine": engine,
        "scan_type": scan_type,
        "target": target,
        "services": services or [],
        "findings": findings or [],
        "raw": raw,
        "error": error,
        "os_info": os_info,
    }
