"""Build isolated C# fixtures at each limit and one over it."""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def fixture(folder, name, text):
    (folder / f"{name}.cs").write_text(text, encoding="utf-8")


def class_part(lines):
    return "namespace Sample;\n\npublic sealed partial class Account\n{\n" + "    // part\n" * (lines - 3) + "}\n"


def method(lines, parameters, depth):
    args = ", ".join(f"int x{i}" for i in range(parameters))
    result = " + ".join(f"x{i}" for i in range(parameters))
    body = [f"    public static int Sum({args})", "    {"]
    for i in range(depth):
        indent = "    " * (2 + i)
        body.extend([f"{indent}if (x{i} > 0)", indent + "{"])
    body.append("    " * (2 + depth) + f"return {result};")
    for i in reversed(range(depth)):
        body.append("    " * (2 + i) + "}")
    body.extend(["        return 0;", "    }"])
    body[2:2] = ["        // calculation"] * (lines - len(body))
    return "namespace Sample;\n\npublic static class Calculator\n{\n" + "\n".join(body) + "\n}\n"


def build(folder, expected):
    command = ["dotnet", "build", "-c", "Release", "--nologo", "-v:q"]
    result = subprocess.run(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    errors = set(re.findall(r"error (\w+):", result.stdout))
    if errors != expected or bool(result.returncode) != bool(expected):
        raise SystemExit(result.stdout + f"\nExpected {expected}, got {errors}")
    print("PASS", ", ".join(sorted(errors)) if errors else "inclusive boundaries and generated exclusions")


def check(root):
    inputs = [".editorconfig", "global.json", "src/backend/Directory.Build.props", "src/backend/Directory.Build.targets"]
    for item in [*inputs, "scripts/quality/SourceSizeAnalyzer.cs"]:
        (root / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / item, root / item)
    folder = root / "src" / "backend" / "tests" / "Example"
    folder.mkdir(parents=True)
    (folder / "Example.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net11.0</TargetFramework></PropertyGroup></Project>\n'
    )
    fixture(folder, "Account", class_part(250))
    fixture(folder, "Account.Other", class_part(250))
    fixture(folder, "Account.g", class_part(501))
    (folder / "Migrations").mkdir()
    fixture(folder, "Migrations/Initial", "// generated scaffold\n" * 501)
    fixture(folder, "Migrations/Initial.Designer", "// paired designer\n")
    fixture(folder, "Line", "//" + "x" * 138 + "\n")
    fixture(folder, "File", "// comment\n" * 500)
    fixture(folder, "Calculator", method(80, 6, 4))
    build(folder, set())
    fixture(folder, "Account.Other", class_part(251))
    build(folder, {"IB1006"})
    fixture(folder, "Account.Other", class_part(250))
    fixture(folder, "Line", "//" + "x" * 139 + "\n")
    fixture(folder, "Migrations/Handwritten", "// comment\n" * 501)
    fixture(folder, "Calculator", method(81, 7, 5))
    build(folder, {"IB1001", "IB1002", "IB1003", "IB1004", "IB1005"})


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        check(Path(temp).resolve())
