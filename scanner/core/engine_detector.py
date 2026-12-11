import logging
import shutil

logger = logging.getLogger("scanner.detector")

ENGINES = {
    "nmap": {"engine_type": "nmap", "scan_type": "network"},
    "nuclei": {"engine_type": "nuclei", "scan_type": "web"},
    "trivy": {"engine_type": "trivy", "scan_type": "image"},
}


def detect_engines():
    """探测外部扫描工具是否安装，返回 {name: {detected, version}}。"""
    result = {}
    for name, meta in ENGINES.items():
        path = shutil.which(name)
        detected = bool(path)
        version = None
        if detected:
            try:
                import subprocess
                out = subprocess.run([name, "--version"], capture_output=True, text=True, timeout=5)
                version = (out.stdout or out.stderr).strip().split("\n")[0][:100]
            except Exception:
                version = path
        result[name] = {
            "name": name,
            "engine_type": meta["engine_type"],
            "scan_type": meta["scan_type"],
            "detected": detected,
            "version": version,
        }
    return result
