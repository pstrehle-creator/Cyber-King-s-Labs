#!/usr/bin/env python3
"""
Grayskull Lab auto-grader.

Each scenario folder has a `questions.yaml`. Answers are stored as salted
SHA-256 hashes so the repo can be public without spoiling the labs.

Usage:
  grade.py list                         # show all scenarios
  grade.py run 03-password-spray        # interactive PBQ session
  grade.py check 03-password-spray answers.yaml   # grade a file of answers
  grade.py hash 03-password-spray "answer text"   # (authors) make a hash
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required:  pip install pyyaml")

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"

GREEN, RED, DIM, BOLD, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"
if not sys.stdout.isatty():
    GREEN = RED = DIM = BOLD = RESET = ""


def normalize(answer: str, kind: str = "text") -> str:
    """Make answers comparable: case, whitespace, and list order don't matter."""
    a = str(answer).strip().lower()
    a = re.sub(r"\s+", " ", a)
    if kind == "list":
        items = [i.strip() for i in re.split(r"[,\s]+", a) if i.strip()]
        return ",".join(sorted(set(items)))
    if kind == "ordered":
        items = [i.strip() for i in re.split(r"[,\s>]+", a) if i.strip()]
        return ",".join(items)
    if kind == "number":
        try:
            return f"{float(a):g}"
        except ValueError:
            return a
    return a


def digest(scenario_id: str, answer: str, kind: str = "text") -> str:
    salt = f"grayskull::{scenario_id}::"
    return hashlib.sha256((salt + normalize(answer, kind)).encode()).hexdigest()


def load(scenario: str) -> dict:
    matches = [p for p in SCENARIOS.iterdir() if p.is_dir() and p.name.startswith(scenario)]
    if not matches:
        sys.exit(f"No scenario matching '{scenario}'. Try: grade.py list")
    path = matches[0] / "questions.yaml"
    data = yaml.safe_load(path.read_text())
    data["_dir"] = matches[0]
    return data


def is_correct(sc: dict, q: dict, answer: str) -> bool:
    kind = q.get("kind", "text")
    accepted = q["answer_sha256"]
    accepted = accepted if isinstance(accepted, list) else [accepted]
    return digest(sc["id"], answer, kind) in accepted


def report(sc: dict, results: list) -> int:
    score = sum(q.get("points", 1) for q, ok in results if ok)
    total = sum(q.get("points", 1) for q, _ in results)
    pct = round(100 * score / total) if total else 0
    passed = pct >= sc.get("pass_percent", 80)
    print(f"\n{BOLD}Score: {score}/{total} ({pct}%) — {'PASS' if passed else 'keep practicing'}{RESET}")
    objs = sorted({o for q, ok in results if not ok for o in q.get("objectives", [])})
    if objs:
        print(f"{DIM}Review these exam objectives: {', '.join(objs)}{RESET}")
    return 0 if passed else 1


def cmd_list(_):
    for d in sorted(p for p in SCENARIOS.iterdir() if (p / "questions.yaml").exists()):
        sc = yaml.safe_load((d / "questions.yaml").read_text())
        print(f"{BOLD}{d.name:32}{RESET} [{sc.get('exam', '')}] {sc.get('title', '')}")


def cmd_run(args):
    sc = load(args.scenario)
    print(f"{BOLD}{sc['title']}{RESET}  ({sc.get('exam', '')})\n{sc.get('brief', '').strip()}\n")
    results = []
    for i, q in enumerate(sc["questions"], 1):
        print(f"{BOLD}Q{i}.{RESET} {q['prompt'].strip()}")
        if q.get("kind") in ("list", "ordered"):
            print(f"{DIM}   (separate multiple values with commas){RESET}")
        tries = q.get("attempts", 2)
        ok = False
        for t in range(tries):
            try:
                ans = input("   > ")
            except EOFError:
                ans = ""
            if is_correct(sc, q, ans):
                ok = True
                print(f"   {GREEN}Correct.{RESET}")
                break
            left = tries - t - 1
            print(f"   {RED}Not quite.{RESET}" + (f" {DIM}Hint: {q['hint']}{RESET}" if q.get("hint") and left else ""))
        if not ok and q.get("explain"):
            print(f"   {DIM}{q['explain'].strip()}{RESET}")
        results.append((q, ok))
        print()
    return report(sc, results)


def cmd_check(args):
    sc = load(args.scenario)
    given = yaml.safe_load(Path(args.answers).read_text()) or {}
    results = []
    for q in sc["questions"]:
        ok = is_correct(sc, q, given.get(q["id"], ""))
        print(f"{GREEN + 'PASS' if ok else RED + 'FAIL'}{RESET}  {q['id']}")
        results.append((q, ok))
    return report(sc, results)


def cmd_hash(args):
    sc = load(args.scenario)
    print(digest(sc["id"], args.answer, args.kind))


def main():
    ap = argparse.ArgumentParser(description="Grayskull Lab PBQ grader")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    p = sub.add_parser("run"); p.add_argument("scenario"); p.set_defaults(fn=cmd_run)
    p = sub.add_parser("check"); p.add_argument("scenario"); p.add_argument("answers"); p.set_defaults(fn=cmd_check)
    p = sub.add_parser("hash"); p.add_argument("scenario"); p.add_argument("answer")
    p.add_argument("--kind", default="text", choices=["text", "list", "ordered", "number"])
    p.set_defaults(fn=cmd_hash)
    args = ap.parse_args()
    sys.exit(args.fn(args) or 0)


if __name__ == "__main__":
    main()
