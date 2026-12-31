from .base import ModuleTestBase
from wildbot.test.worker import HTTPSERVER_PORT


class TestTCP_Portscan(ModuleTestBase):
    targets = ["127.0.0.1"]
    modules_overrides = ["tcp_portscan"]
    config_overrides = {
        "modules": {
            "tcp_portscan": {
                "ports": f"{HTTPSERVER_PORT},1",
                "timeout": 1.0,
                "concurrency": 10,
            }
        }
    }

    def check(self, module_test, events):
        open_ports = [e.data for e in events if e.type == "OPEN_TCP_PORT"]
        assert f"127.0.0.1:{HTTPSERVER_PORT}" in open_ports, (
            f"Expected 127.0.0.1:{HTTPSERVER_PORT} in open ports, got {open_ports}"
        )
