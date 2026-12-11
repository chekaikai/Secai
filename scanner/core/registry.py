import importlib
import logging

logger = logging.getLogger("scanner.registry")

_PLUGIN_MODULES = [
    "scanner.plugins.network.builtin_port_scanner",
    "scanner.plugins.network.nmap_plugin",
    "scanner.plugins.network.ssl_tls_plugin",
    "scanner.plugins.web.builtin_http_scanner",
    "scanner.plugins.web.nuclei_plugin",
    "scanner.plugins.host.linux_baseline",
    "scanner.plugins.host.os_vuln_plugin",
    "scanner.plugins.host.mysql_baseline",
    "scanner.plugins.host.redis_baseline",
    "scanner.plugins.host.ssh_baseline",
    "scanner.plugins.host.windows_baseline",
    "scanner.plugins.host.docker_baseline",
    "scanner.plugins.host.k8s_check_plugin",
    "scanner.plugins.image.trivy_plugin",
]

_FALLBACK = {
    "nmap": "builtin_port",
    "nuclei": "builtin_web",
    "trivy": None,
}


class PluginRegistry:
    def __init__(self):
        self._plugins = {}

    def register(self, plugin):
        self._plugins[plugin.name] = plugin

    def get(self, name):
        return self._plugins.get(name)

    def get_by_type(self, scan_type):
        return [p for p in self._plugins.values() if p.scan_type == scan_type]

    def all(self):
        return list(self._plugins.values())

    def get_with_fallback(self, name):
        """取插件，若未注册或不可用则降级到内置引擎。返回 (plugin, engine_actual)。"""
        plugin = self._plugins.get(name)
        if plugin and plugin.detect():
            return plugin, name
        fb = _FALLBACK.get(name)
        if fb and fb in self._plugins:
            return self._plugins[fb], fb
        return None, name


registry = PluginRegistry()


def load_plugins():
    for module in _PLUGIN_MODULES:
        try:
            importlib.import_module(module)
        except Exception as e:  # pragma: no cover
            logger.warning("加载插件 %s 失败: %s", module, e)
