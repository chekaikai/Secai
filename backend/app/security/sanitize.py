"""敏感信息脱敏工具：扫描结果/证据在提交外部模型前进行脱敏。"""

import re

SENSITIVE_PATTERNS = [
    (r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1******"),
    (r"(Authorization:\s*)[^\r\n]+", r"\1******"),
    (r"(password\s*[=:]\s*)[^\s;,\"]+", r"\1******"),
    (r"(passwd\s*[=:]\s*)[^\s;,\"]+", r"\1******"),
    (r"(api[_-]?key\s*[=:]\s*)[^\s;,\"]+", r"\1******"),
    (r"(secret\s*[=:]\s*)[^\s;,\"]+", r"\1******"),
    (r"(token\s*[=:]\s*)[^\s;,\"]+", r"\1******"),
    (r"(AKIA[A-Z0-9]{16})", "AKIA********"),
]


def sanitize_text(text: str) -> str:
    if not text:
        return text
    result = text
    for pattern, repl in SENSITIVE_PATTERNS:
        result = re.sub(pattern, repl, result, flags=re.IGNORECASE)
    return result
