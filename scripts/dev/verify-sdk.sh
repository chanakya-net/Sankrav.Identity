#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
work=$(mktemp -d)
trap 'python3 -c "import shutil,sys;shutil.rmtree(sys.argv[1])" "$work"' EXIT
cp -R "$root/src/samples/IdentityConsumer" "$work/sample"
mkdir "$work/feed"
for name in Contracts Client AspNetCore; do
  dotnet pack "$root/src/backend/shared/Sankrav.Identity.$name" -c Release --no-build -o "$work/feed"
done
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
dotnet restore sample --configfile "$work/NuGet.Config"
dotnet build sample -c Release --no-restore
python3 - <<'PY'
import json,pathlib,zipfile,hashlib
libraries=json.load(open('sample/obj/project.assets.json'))['libraries']
assert sorted(x.split('/')[0] for x in libraries if x.startswith('Sankrav.')) == [
 'Sankrav.Identity.AspNetCore','Sankrav.Identity.Client','Sankrav.Identity.Contracts']
assert not any('EntityFrameworkCore' in x or 'MessageBridge' in x for x in libraries)
for artifact in sorted(pathlib.Path('feed').glob('*.nupkg')):
 with zipfile.ZipFile(artifact) as z:
  assert 'README.md' in z.namelist()
  assert not any(x.endswith(('.pfx','.pem','.key')) for x in z.namelist())
  if '.Contracts.' in artifact.name:
   assert 'contracts/v1/event-acknowledgement.schema.json' in z.namelist()
 print(artifact.name, hashlib.sha256(artifact.read_bytes()).hexdigest())
PY
