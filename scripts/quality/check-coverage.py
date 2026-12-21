#!/usr/bin/env python3
"""Enforce minimum line coverage across Sankrav.Identity production assemblies."""
import argparse
import glob
import re
import sys
import xml.etree.ElementTree as ET


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check Cobertura line coverage against threshold.")
    parser.add_argument("--report", help="Path to Cobertura XML file. Defaults to latest under TestResults/merged/.")
    parser.add_argument("--min-total", type=float, default=90.0, help="Minimum aggregate line coverage percent.")
    parser.add_argument("--min-assembly", type=float, default=90.0, help="Minimum per-assembly line coverage percent.")
    return parser.parse_args()


def collect_report_paths(explicit_report: str | None) -> list[str]:
    if explicit_report:
        return [explicit_report]

    merged = sorted(glob.glob("TestResults/merged/*.cobertura.xml"))
    if merged:
        return [merged[-1]]

    direct = sorted(glob.glob("TestResults/*.cobertura.xml"))
    if direct:
        return direct

    return sorted(glob.glob("src/backend/tests/**/TestResults/*.cobertura.xml", recursive=True))


def main() -> int:
    args = parse_args()
    report_paths = collect_report_paths(args.report)
    if not report_paths:
        print(
            "ERROR: No Cobertura XML report found under TestResults/merged/, TestResults/, or src/backend/tests/**/TestResults/",
            file=sys.stderr,
        )
        return 2

    line_hits: dict[tuple[str, str, str, int], int] = {}
    for report_path in report_paths:
        tree = ET.parse(report_path)
        root = tree.getroot()
        for pkg in root.findall(".//package"):
            name = pkg.attrib["name"]
            if not name.startswith("Sankrav.Identity.") or "Tests" in name or "Benchmarks" in name:
                continue

            for cls in pkg.findall(".//class"):
                fname = cls.attrib.get("filename", "")
                cname = cls.attrib.get("name", "")
                path = fname.replace("\\", "/")
                scaffold = ".Migrations/Migrations/" in path and (
                    path.endswith((".Designer.cs", "ModelSnapshot.cs"))
                    or re.search(r"/\d{14}_\w+\.cs$", path)
                )
                if (
                    scaffold
                    or "/obj/" in path
                    or path.endswith(".g.cs")
                    or "Generated" in fname
                    or "JsonContext" in cname
                    or "ContractJson" in cname
                ):
                    continue

                for line in cls.findall("./lines/line"):
                    key = (name, cname, fname, int(line.attrib["number"]))
                    hits = int(line.attrib["hits"])
                    if key not in line_hits or hits > line_hits[key]:
                        line_hits[key] = hits

    by_pkg: dict[str, list[int]] = {}
    for (pkg_name, _, _, _), hits in line_hits.items():
        counts = by_pkg.setdefault(pkg_name, [0, 0])
        counts[1] += 1
        if hits > 0:
            counts[0] += 1

    total_lines = 0
    covered_lines = 0
    failures: list[str] = []

    for name in sorted(by_pkg):
        pkg_covered, pkg_lines = by_pkg[name]
        if pkg_lines == 0:
            continue

        total_lines += pkg_lines
        covered_lines += pkg_covered
        pct = (pkg_covered / pkg_lines) * 100.0
        status = "PASS" if pct >= args.min_assembly else "FAIL"
        print(f"[{status}] {name:35s} {pkg_covered:4d}/{pkg_lines:4d} ({pct:5.1f}%)")
        if pct < args.min_assembly:
            failures.append(f"{name} ({pct:.1f}% < {args.min_assembly:.1f}%)")

    if total_lines == 0:
        print("ERROR: No production lines found in coverage report.", file=sys.stderr)
        return 2

    total_pct = (covered_lines / total_lines) * 100.0
    print("-" * 65)
    print(f"TOTAL handwritten src: {covered_lines}/{total_lines} ({total_pct:.1f}%, required >= {args.min_total:.1f}%)")

    if total_pct < args.min_total:
        failures.append(f"TOTAL ({total_pct:.1f}% < {args.min_total:.1f}%)")

    if failures:
        print("Coverage gate FAILED: " + ", ".join(failures), file=sys.stderr)
        return 1

    print("Coverage gate PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
