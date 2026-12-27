#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
work=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$work"' EXIT
cp -R "$root/src/samples/IdentityConsumer" "$work/sample"
version=${1:-1.1.0-preview.11}
mkdir "$work/feed"
if [[ -n "${2:-}" ]]; then
  cp "$2"/*.nupkg "$work/feed/"
else
  for name in Contracts Client AspNetCore; do
    dotnet pack "$root/src/backend/shared/Sankrav.Identity.$name" -c Release --no-build -p:Version="$version" -o "$work/feed"
  done
fi
cp "$root/global.json" "$work/"
cd "$work"
cat > NuGet.Config <<'XML'
<configuration>
  <packageSources>
    <clear /><add key="candidate" value="./feed" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="candidate"><package pattern="Sankrav.Identity.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML
export NUGET_PACKAGES="$work/cache"
dotnet restore sample -p:IdentityVersion="$version" --configfile "$work/NuGet.Config"
dotnet build sample -c Release -p:IdentityVersion="$version" --no-restore
python3 - "$version" <<'PY'
import json,pathlib,zipfile,hashlib,sys
libraries=json.load(open('sample/obj/project.assets.json'))['libraries']
expected={f"Sankrav.Identity.{name}/{sys.argv[1]}" for name in ("AspNetCore","Client","Contracts")}
assert {x for x in libraries if x.startswith("Sankrav.")} == expected
assert {p.stem for p in pathlib.Path("feed").glob("*.nupkg")} == {x.replace("/", ".") for x in expected}
assert not any('EntityFrameworkCore' in x or 'MessageBridge' in x for x in libraries)
for artifact in sorted(pathlib.Path('feed').glob('*.nupkg')):
 with zipfile.ZipFile(artifact) as z:
  assert 'README.md' in z.namelist()
  assert not any(x.endswith(('.pfx','.pem','.key')) for x in z.namelist())
  if '.Contracts.' in artifact.name:
   assert 'contracts/v1/event-acknowledgement.schema.json' in z.namelist()
 print(artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest())
PY
