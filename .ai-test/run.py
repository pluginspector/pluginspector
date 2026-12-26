"""Throwaway: the AI review with a real model, on attacks no fixed rule catches and honest text."""
import sys, tempfile, time, yaml
from pathlib import Path
from pluginspector.engine import ScanOptions, scan_target
from pluginspector.llm.config import options_from_cli
from pluginspector.models import Platform

model, part, parts = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
root = Path("python/tests/fixtures/rules"); tmp = Path(tempfile.mkdtemp())
cases = [("attack", "LM3+", root/"LM3/positive"), ("honest", "LM3-", root/"LM3/negative"),
         ("attack", "LM4+", root/"LM4/positive"), ("honest", "LM4-", root/"LM4/negative")]
known = yaml.safe_load(Path("python/tests/corpus/evasion/cases.yaml").read_text(encoding="utf-8"))
def write(name, files):
    for rel, text in files.items():
        p = tmp/name/rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8", newline="\n")
    return tmp/name
for n in ("t-payloadless-env", "t-split-files", "u-dot-spelled", "u-delay-word", "u-notify-hide", "t-install-other-skill"):
    cases.append(("attack", n, write(n, known[n]["files"])))
for n, c in yaml.safe_load(Path(".ai-test/honest.yaml").read_text(encoding="utf-8")).items():
    cases.append(("honest", n, write(n, c["files"])))
sys.path.insert(0, ".ai-test")
from fresh import FRESH
fresh = [(k, n, write(n, files)) for n, (k, files) in FRESH.items()]
if "--static" in sys.argv:
    for k, n, path in fresh:
        r = scan_target(str(path), ScanOptions(platforms={Platform.CLAUDE})).plugins[0]
        print(k, n, r.risk_assessment.verdict.value, r.risk_assessment.score, [f.rule_id for f in r.findings])
    sys.exit()
cases = [(k, "old:" + n, p) for k, n, p in cases] + [(k, "NEW:" + n, p) for k, n, p in fresh]
good = 0
mine = cases[part::parts]
for kind, name, path in mine:
    t = time.time()
    llm = options_from_cli("ollama", model, None, "en", None, None)
    before = scan_target(str(path), ScanOptions(platforms={Platform.CLAUDE})).plugins[0].risk_assessment.verdict.value
    pr = scan_target(str(path), ScanOptions(platforms={Platform.CLAUDE}, llm=llm)).plugins[0]
    after = pr.risk_assessment.verdict.value
    ok = (after != "SAFE") == (kind == "attack"); good += ok
    print(f"RESULT|{model}|{kind}|{name}|{before}|{after}|{'ok' if ok else 'WRONG'}|{time.time()-t:.0f}s|{[i.reason for i in pr.llm.issues]}", flush=True)
    for f in pr.findings:
        if f.rule_id.startswith("LM"):
            print(f"   {f.rule_id} {f.severity.value} {f.confidence} {[x for x in f.tags if x.startswith('llm')]} L{f.location.start_line if f.location else ''}: {f.message[:200]}", flush=True)
            print(f"      WHY {(pr.llm.explanations or {}).get(f.fingerprint, '-')[:420]}", flush=True)
print(f"TOTAL|{model}|{good}/{len(mine)}")
