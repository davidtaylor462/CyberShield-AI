import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def test_relative_links_resolve():
    broken = []
    for page in PAGES:
        for target in re.findall(r"\]\(([^)\s]+)\)", page.read_text()):
            path = target.split("#")[0]
            if path and "://" not in path and not (page.parent / path).exists():
                broken.append(f"{page.name}: {target}")
    assert not broken


def test_documented_make_targets_exist():
    makefile = (ROOT / "Makefile").read_text()
    targets = set(re.findall(r"^([a-z0-9-]+):", makefile, re.M))
    for page in PAGES:
        text = page.read_text()
        code = re.findall(r"```.*?```|`[^`\n]+`", text, re.S)
        for block in code:
            for target in re.findall(r"\bmake ([a-z][a-z0-9-]*)", block):
                assert target in targets, f"{page.name}: make {target}"


def test_readme_says_what_is_unproven():
    readme = (ROOT / "README.md").read_text()
    assert "not measured on a real model" in readme
    assert "(docs/deployment.md)" in readme and "(docs/demo.md)" in readme
    assert "tested end to end on every push" not in readme  # the pipeline has not run yet
