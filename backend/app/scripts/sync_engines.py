from datetime import datetime

from ..core.database import SessionLocal
from ..models.scan import ScanEngine
from scanner.core.engine_detector import detect_engines

BUILTIN_ENGINES = [
    {"name": "builtin_port", "engine_type": "builtin_port", "version": "1.0", "scan_type": "network"},
    {"name": "builtin_web", "engine_type": "builtin_web", "version": "1.0", "scan_type": "web"},
    {"name": "ssl_tls", "engine_type": "ssl_tls", "version": "1.0", "scan_type": "network"},
    {"name": "linux_baseline", "engine_type": "linux_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "os_vuln", "engine_type": "os_vuln", "version": "1.0", "scan_type": "host"},
    {"name": "mysql_baseline", "engine_type": "mysql_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "redis_baseline", "engine_type": "redis_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "ssh_baseline", "engine_type": "ssh_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "windows_baseline", "engine_type": "windows_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "docker_baseline", "engine_type": "docker_baseline", "version": "1.0", "scan_type": "host"},
    {"name": "k8s_check", "engine_type": "k8s_check", "version": "1.0", "scan_type": "host"},
]


def sync_engines():
    """同步扫描引擎状态到 scan_engine 表（内置引擎 + 外部工具探测）。"""
    db = SessionLocal()
    try:
        external = detect_engines()
        all_engines = BUILTIN_ENGINES + [
            {
                "name": name,
                "engine_type": meta["engine_type"],
                "version": meta["version"],
                "scan_type": meta["scan_type"],
                "detected": meta["detected"],
            }
            for name, meta in external.items()
        ]
        for item in all_engines:
            engine = db.query(ScanEngine).filter(ScanEngine.name == item["name"]).first()
            if engine:
                engine.engine_type = item["engine_type"]
                engine.version = item.get("version")
                engine.detected = item.get("detected", True)
                engine.last_detected_at = datetime.now()
            else:
                db.add(ScanEngine(
                    name=item["name"],
                    engine_type=item["engine_type"],
                    version=item.get("version"),
                    detected=item.get("detected", True),
                    last_detected_at=datetime.now(),
                ))
        db.commit()
    finally:
        db.close()
