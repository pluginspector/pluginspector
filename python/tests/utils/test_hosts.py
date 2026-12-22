import pytest

from pluginspector.utils.hosts import host_kind


@pytest.mark.parametrize(
    ("host", "kind"),
    [
        ("1.2.3.4", "ip"),
        ("203.0.113.7", "ip"),
        ("169.254.169.254", "ip"),
        ("127.0.0.1", "loopback"),
        ("10.0.0.5", "loopback"),
        ("172.20.1.1", "loopback"),
        ("192.168.1.10", "loopback"),
        ("localhost", "loopback"),
        ("::1", "loopback"),
        ("[fd00::1]", "loopback"),
        ("2001:db8::1", "ip"),
        ("abc.trycloudflare.com", "tunnel"),
        ("x.ngrok-free.app", "tunnel"),
        ("pastebin.com", "paste"),
        ("bit.ly", "shortener"),
        ("github.com", "normal"),
        ("notbit.ly.example.invalid", "normal"),
        ("GitHub.COM.", "normal"),
    ],
)
def test_host_kind(host: str, kind: str) -> None:
    assert host_kind(host) == kind
