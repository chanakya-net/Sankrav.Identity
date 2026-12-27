"""Publish only the tested package family from the current, successful main build."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib import request, error
from xml.etree import ElementTree
import zipfile

REPO = "chanakya-net/Sankrav.Identity"
SEED = (1, 2, 0)
PACKAGES = {
    "Sankrav.Identity.Contracts": set(),
    "Sankrav.Identity.Client": {"Sankrav.Identity.Contracts"},
    "Sankrav.Identity.AspNetCore": {"Sankrav.Identity.Client"},
}
PREFIX = "Sankrav.Identity."
FEED = "https://nuget.pkg.github.com/chanakya-net/"
STABLE = re.compile(r"packages-v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def api(path, *args):
    return json.loads(gh("api", f"repos/{REPO}/{path}", *args))


def trusted_build(allow_ancestor=False):
    sha = os.environ["GITHUB_SHA"]
    require(os.environ["GITHUB_REPOSITORY"] == REPO and os.environ["GITHUB_REF"] == "refs/heads/main"
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch", "Use a manual dispatch from main")
    tip = api("git/ref/heads/main")["object"]["sha"]
    if sha != tip:
        require(allow_ancestor and api(f"compare/{sha}...{tip}")["status"] == "ahead",
                "Main has advanced. Select its new successful build or resume the reserved draft.")
    build = os.environ["BUILD"]
    require(re.fullmatch(r"[1-9][0-9]{0,19}", build), "Expected a build run ID")
    run = api(f"actions/runs/{build}")
    require(run["path"] == ".github/workflows/build.yml" and run["event"] == "push" and run["head_branch"] == "main"
            and run["conclusion"] == "success" and run["head_sha"] == sha and run["head_repository"]["full_name"] == REPO,
            "Expected a successful push build of this repository's current main commit")
    return sha, tip


def select_version(releases, bump, sha):
    versions = []
    for release in releases:
        match = STABLE.fullmatch(release["tag_name"])
        if not match or release["draft"] or release["prerelease"]:
            continue
        require(release["target_commitish"] != sha, "Commit already released")
        versions.append(tuple(map(int, match.groups())))
    if not versions:
        return ".".join(map(str, SEED))
    version = list(max(versions))
    index = ("major", "minor", "patch").index(bump)
    version[index] += 1
    version[index+1:] = [0] * (2-index)
    return ".".join(map(str, max(tuple(version), SEED)))


def resolve(resume=False):
    sha, tip = trusted_build(allow_ancestor=resume)
    releases = [r for page in api("releases?per_page=100", "--paginate", "--slurp") for r in page]
    version = select_version(releases, os.environ["BUMP"], sha)
    tag = f"packages-v{version}"
    drafts = [r for r in releases if r["draft"] and STABLE.fullmatch(r["tag_name"])]
    require(not drafts or (len(drafts) == 1 and drafts[0]["tag_name"] == tag and drafts[0]["target_commitish"] == sha),
            "Resolve the existing package draft before reserving another version")
    tags = api("git/matching-refs/tags/packages-v")
    if sha != tip:
        require(drafts and any(ref["ref"] == f"refs/tags/{tag}" for ref in tags), "No existing reservation for the earlier build")
    for ref in tags:
        if ref["ref"] == f"refs/tags/{tag}":
            require(drafts and ref["object"]["sha"] == sha, "Version already tagged outside the matching draft")
        else:
            require(ref["object"]["sha"] != sha, "Commit already tagged")
    return version, drafts[0] if drafts else None


def validate(directory, version, sha):
    require(STABLE.fullmatch("packages-v" + version), "Invalid release version")
    names = {f"{package}.{version}.nupkg" for package in PACKAGES}
    require({p.name for p in directory.iterdir()} == names, "Expected exactly the three release archives")
    checksums = []
    for package, dependencies in PACKAGES.items():
        path = directory / f"{package}.{version}.nupkg"
        require(path.is_file() and not path.is_symlink(), "Expected a regular archive")
        with zipfile.ZipFile(path) as archive:
            paths = archive.namelist()
            require(len(paths) == len(set(paths)) and archive.testzip() is None, "Invalid ZIP entries")
            require([n for n in paths if n.lower().endswith(".nuspec")] == [package + ".nuspec"], "Unexpected nuspec")
            require(f"lib/net11.0/{package}.dll" in paths, "Missing package assembly")
            metadata = ElementTree.fromstring(archive.read(package + ".nuspec")).find("{*}metadata")
            require(metadata.findtext("{*}id") == package and metadata.findtext("{*}version") == version, "Wrong ID or version")
            repo = metadata.find("{*}repository")
            require(repo.get("url") == f"https://github.com/{REPO}" and repo.get("commit") == sha, "Wrong source repository or commit")
            refs = [d for d in metadata.findall("./{*}dependencies//{*}dependency") if d.get("id").lower().startswith(PREFIX.lower())]
            require({d.get("id") for d in refs} == dependencies and all(d.get("version") == f"[{version}]" for d in refs),
                    "Package family dependencies must be exact and from this release")
        checksums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
    return "".join(sorted(checksums, key=lambda line: line.split()[1]))


def normalize(directory):
    # NuGet writes wall-clock ZIP timestamps. Normalize before testing so a retry can reproduce the recorded bytes.
    for path in directory.glob("*.nupkg"):
        with zipfile.ZipFile(path) as source, zipfile.ZipFile(path.with_suffix(".tmp"), "w") as target:
            for entry in source.infolist():
                target.writestr(zipfile.ZipInfo(entry.filename), source.read(entry), compress_type=zipfile.ZIP_DEFLATED)
        path.with_suffix(".tmp").replace(path)


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def asset_hashes(release):
    return {asset["name"]: asset["digest"] for asset in release["assets"]}


def release_notes(checksum):
    return (f"Packages built and tested from {os.environ['GITHUB_SHA']}. "
            f"See the [successful build](https://github.com/{REPO}/actions/runs/{os.environ['BUILD']}).\n\n"
            f"SHA256SUMS digest {checksum}")


def check_tag(tag):
    target = api(f"git/ref/tags/{tag}")["object"]
    require(target["type"] == "commit" and target["sha"] == os.environ["GITHUB_SHA"], "Unexpected release tag target")


def reserve(version, directory):
    current, draft = resolve(resume=True)
    require(current == version, "Release version changed")
    tag = f"packages-v{version}"
    sums = validate(directory, version, os.environ["GITHUB_SHA"])
    manifest = directory.parent / "SHA256SUMS"
    manifest.write_text(sums)
    files = [manifest, *directory.glob("*.nupkg")]
    expected = {p.name: digest(p) for p in files}
    notes = release_notes(expected["SHA256SUMS"])
    if draft is None:
        draft = api("releases", "-X", "POST", "-f", "tag_name=" + tag, "-f", "name=" + tag,
                    "-f", "target_commitish=" + os.environ["GITHUB_SHA"], "-F", "draft=true", "-f", "body=" + notes)
    require(draft["body"] == notes, "Draft build or checksums differ. Do not replace any assets.")
    existing = asset_hashes(draft)
    require(existing.items() <= expected.items(), "Draft assets differ from this build")
    # Reserve the lightweight tag on the current main commit before publishing any registry bytes.
    # A subsequent main workflow edit can prevent GITHUB_TOKEN creating that tag retroactively.
    refs = api(f"git/matching-refs/tags/{tag}")
    if not any(ref["ref"] == f"refs/tags/{tag}" for ref in refs):
        sha, _ = trusted_build()
        api("git/refs", "-X", "POST", "-f", f"ref=refs/tags/{tag}", "-f", f"sha={sha}")
    check_tag(tag)
    for path in files:
        if path.name not in existing:
            gh("release", "upload", tag, str(path), "--repo", REPO)
    require(asset_hashes(api(f"releases/{draft['id']}")) == expected, "Incomplete draft")
    return draft["id"], bool(existing)


class SafeRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "Unexpected registry redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_registry(url, missing_ok=False):
    require(url.startswith(FEED), "Unexpected NuGet source")
    credentials = os.environ["GITHUB_ACTOR"] + ":" + os.environ["GH_TOKEN"]
    req = request.Request(url)
    req.add_unredirected_header("Authorization", "Basic " + base64.b64encode(credentials.encode()).decode())
    try:
        with request.build_opener(SafeRedirect).open(req, timeout=60) as response:
            return response.read()
    except error.HTTPError as exc:
        if missing_ok and exc.code == 404:
            return None
        raise


def push_package(path):
    # The index requires Basic authentication before NuGet can discover the push URL.
    # The .NET 11 CLI reads both credentials from the environment. Never write a token to disk or pass it in argv.
    token = os.environ["GH_TOKEN"]
    credentials = f"Username={os.environ['GITHUB_ACTOR']};Password={token};ValidAuthenticationTypes=Basic"
    with tempfile.TemporaryDirectory() as work:
        config = Path(work, "NuGet.Config")
        config.write_text(f'<configuration><packageSources><clear/><add key="github" value="{FEED}index.json"/>'
                          '</packageSources></configuration>')
        subprocess.run(["dotnet", "nuget", "push", str(path), "--source", "github", "--configfile", str(config), "--no-symbols"],
                       check=True, env={**os.environ, "NUGET_API_KEY": token, "NuGetPackageSourceCredentials_github": credentials})


def registry(directory, version, publish, retry=False):
    index = json.loads(read_registry(FEED + "index.json"))
    base = next(r["@id"] for r in index["resources"] if r["@type"].startswith("PackageBaseAddress/"))
    for package in PACKAGES:
        path = directory / f"{package}.{version}.nupkg"
        url = f"{base.rstrip('/')}/{package.lower()}/{version}/{path.name.lower()}"
        if publish:
            existing = read_registry(url, missing_ok=True)
            if existing is None:
                push_package(path)
            else:
                require(retry and existing == path.read_bytes(), f"Registry conflict for {package}")
        else:
            for _ in range(12):
                data = read_registry(url, missing_ok=True)
                if data is not None:
                    break
                time.sleep(5)
            require(data is not None, f"{package} missing in registry")
            path.write_bytes(data)


def finish(directory, version, checksum):
    sha, _ = trusted_build(allow_ancestor=True)
    tag = "packages-v" + version
    release_id = os.environ["DRAFT"]
    require(re.fullmatch(r"[1-9][0-9]*", release_id), "Invalid draft ID")
    path = "releases/" + release_id
    expected = {p.name: digest(p) for p in directory.iterdir()}
    expected["SHA256SUMS"] = "sha256:" + checksum

    def verified_release():
        check_tag(tag)
        release = api(path)
        require(str(release["id"]) == release_id and release["target_commitish"] == sha
                and release["tag_name"] == tag and not release["prerelease"], "Wrong release")
        require(release["body"] == release_notes(expected["SHA256SUMS"]) and asset_hashes(release) == expected,
                "Release assets or metadata changed after smoke test")
        return release

    if verified_release()["draft"]:
        api(path, "-X", "PATCH", "-F", "draft=false", "-f", "make_latest=false")
        require(not verified_release()["draft"], "Release is still a draft")


def output(name, value):
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        print(f"{name}={value}", file=stream)


def run(command):
    directory = Path("packages")
    if command == "resolve":
        output("version", resolve()[0])
        return
    version = os.environ["VERSION"]
    sha = os.environ["GITHUB_SHA"]
    if command == "normalize":
        normalize(directory)
    if command == "download":
        directory.mkdir()
        registry(directory, version, False)
    sums = validate(directory, version, sha)
    checksum = hashlib.sha256(sums.encode()).hexdigest()
    if command == "normalize":
        output("checksum", checksum)
        return
    require(checksum == os.environ["CHECKSUM"], "Archives differ from the tested build")
    if command == "publish":
        draft_id, retry = reserve(version, directory)
        output("draft", draft_id)
        registry(directory, version, True, retry)
    elif command == "finish":
        finish(directory, version, checksum)
    else:
        require(command in ("download", "validate"), "Unknown operation")


if __name__ == "__main__":
    run(sys.argv[1])
