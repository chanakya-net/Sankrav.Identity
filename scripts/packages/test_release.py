"""Exercise publication boundaries with temporary ZIPs and no network access."""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import release


SHA = "a" * 40
VERSION = "1.2.0"


def record(version, **changes):
    return dict({"draft": False, "prerelease": False, "tag_name": "packages-v" + version, "target_commitish": "main"}, **changes)


class Versions(unittest.TestCase):
    def test_selects_highest_completed_stable_and_resets_lower_parts(self):
        releases = [record("2.4.9"), record("2.4.10"), record("3.0.0", draft=True),
                    record("4.0.0", prerelease=True), record("7.1.2-preview.1")]
        for bump, expected in (("patch", "2.4.11"), ("minor", "2.5.0"), ("major", "3.0.0")):
            self.assertEqual(VERSION, release.select_version([], bump, SHA))
            self.assertEqual(expected, release.select_version(releases, bump, SHA))
        with self.assertRaisesRegex(ValueError, "already released"):
            release.select_version([record(VERSION, target_commitish=SHA)], "patch", SHA)

    @patch.dict(os.environ, GITHUB_SHA=SHA, GITHUB_REPOSITORY=release.REPO, GITHUB_REF="refs/heads/main",
                GITHUB_EVENT_NAME="workflow_dispatch", BUMP="patch", BUILD="123")
    @patch("release.api")
    def test_stale_or_untrusted_build_and_draft_conflicts_stop_the_run(self, api):
        head = {"object": {"sha": SHA}}
        build = {"path": ".github/workflows/build.yml", "event": "push", "head_branch": "main",
                 "head_sha": SHA, "conclusion": "success", "head_repository": {"full_name": release.REPO}}
        api.side_effect = [head, build, [[]], []]
        self.assertEqual((VERSION, None), release.resolve())
        for key, value in {"event": "pull_request", "head_sha": "old", "conclusion": "cancelled", "path": "other.yml"}.items():
            api.side_effect = [head, {**build, key: value}]
            with self.assertRaisesRegex(ValueError, "successful push"):
                release.resolve()
        api.side_effect = [{"object": {"sha": "new"}}]
        with self.assertRaisesRegex(ValueError, "advanced"):
            release.resolve()
        api.side_effect = [head, build, [[record(VERSION, draft=True)]]]
        with self.assertRaisesRegex(ValueError, "existing package draft"):
            release.resolve()
        draft = record(VERSION, target_commitish=SHA, draft=True)
        tag = {"ref": "refs/tags/packages-v1.2.0", "object": {"sha": SHA}}
        api.side_effect = [head, build, [[draft]], [tag]]
        self.assertEqual((VERSION, draft), release.resolve())
        api.side_effect = [head, build, [[]], [tag]]
        with self.assertRaisesRegex(ValueError, "already tagged"):
            release.resolve()


class ReleaseAssets(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name) / "packages"
        self.directory.mkdir()
        for package in release.PACKAGES:
            self.archive(package)

    def archive(self, package, version=VERSION, pin="[1.2.0]"):
        refs = "".join(f'<dependency id="{d}" version="{pin}"/>' for d in release.PACKAGES[package])
        spec = f"""<package xmlns="urn:nuget"><metadata><id>{package}</id><version>{version}</version>
            <repository url="https://github.com/{release.REPO}" commit="{SHA}"/>
            <dependencies><group>{refs}</group></dependencies></metadata></package>"""
        with zipfile.ZipFile(self.directory / f"{package}.{VERSION}.nupkg", "w") as z:
            z.writestr(f"{package}.nuspec", spec)
            z.writestr(f"lib/net11.0/{package}.dll", b"test assembly")

    def test_exact_archives_and_consistent_metadata(self):
        release.normalize(self.directory)
        sums = release.validate(self.directory, VERSION, SHA)
        release.normalize(self.directory)
        self.assertEqual(sums, release.validate(self.directory, VERSION, SHA))
        self.assertEqual(3, len(sums.splitlines()))
        with self.assertRaisesRegex(ValueError, "commit"):
            release.validate(self.directory, VERSION, "wrong")
        self.archive("Sankrav.Identity.Client", pin="1.2.0")
        with self.assertRaisesRegex(ValueError, "exact"):
            release.validate(self.directory, VERSION, SHA)
        self.archive("Sankrav.Identity.Client", version="2.1.0")
        with self.assertRaisesRegex(ValueError, "version"):
            release.validate(self.directory, VERSION, SHA)
        (self.directory / "extra.nupkg").touch()
        with self.assertRaisesRegex(ValueError, "exactly"):
            release.validate(self.directory, VERSION, SHA)

    @patch.dict(os.environ, GITHUB_SHA=SHA, BUILD="123", GITHUB_REPOSITORY=release.REPO, GITHUB_REF="refs/heads/main",
                GITHUB_EVENT_NAME="workflow_dispatch")
    @patch("release.gh")
    @patch("release.api")
    @patch("release.resolve")
    def test_partial_draft_only_adds_missing_matching_assets(self, resolve, api, gh):
        resolve.return_value = VERSION, None
        draft = {"id": 42, "assets": []}

        tags = []
        def reserve_or_read(path, *args):
            if path.startswith("git/matching-refs/tags/"):
                return tags
            if path == "git/ref/heads/main":
                return {"object": {"sha": SHA}}
            if path == "actions/runs/123":
                return {"path": ".github/workflows/build.yml", "event": "push", "head_branch": "main",
                        "head_sha": SHA, "conclusion": "success", "head_repository": {"full_name": release.REPO}}
            if path == "git/refs":
                tags.append({"ref": "refs/tags/packages-v1.2.0", "object": {"type": "commit", "sha": SHA}})
                return tags[0]
            if path.startswith("git/ref/tags/"):
                return tags[0]
            if path == "releases":
                draft["body"] = args[-1].removeprefix("body=")
            return draft

        def upload(_, __, tag, file, *args):
            self.assertEqual("packages-v1.2.0", tag)
            draft["assets"].append({"name": Path(file).name, "digest": release.digest(Path(file))})

        api.side_effect = reserve_or_read
        gh.side_effect = upload
        self.assertEqual((42, False), release.reserve(VERSION, self.directory))
        self.assertEqual(4, gh.call_count)
        resolve.return_value = VERSION, draft
        draft["assets"].pop()
        self.assertEqual((42, True), release.reserve(VERSION, self.directory))
        self.assertEqual(5, gh.call_count)
        draft["assets"][0]["digest"] = "sha256:wrong"
        with self.assertRaisesRegex(ValueError, "differ"):
            release.reserve(VERSION, self.directory)
        self.assertEqual(5, gh.call_count)

    @patch.dict(os.environ, GITHUB_SHA=SHA, BUILD="123", GITHUB_REPOSITORY=release.REPO, GITHUB_REF="refs/heads/main",
                GITHUB_EVENT_NAME="workflow_dispatch", BUMP="patch", DRAFT="42")
    @patch("release.api")
    def test_main_can_advance_after_reservation_and_finish_is_idempotent(self, api):
        manifest = release.validate(self.directory, VERSION, SHA)
        checksum = hashlib.sha256(manifest.encode()).hexdigest()
        assets = [{"name": p.name, "digest": release.digest(p)} for p in self.directory.iterdir()]
        assets.append({"name": "SHA256SUMS", "digest": "sha256:" + checksum})
        draft = record(VERSION, id=42, draft=True, target_commitish=SHA, assets=assets,
                       body=release.release_notes("sha256:" + checksum))
        tag = {"ref": "refs/tags/packages-v1.2.0", "object": {"type": "commit", "sha": SHA}}
        build = {"path": ".github/workflows/build.yml", "event": "push", "head_branch": "main",
                 "head_sha": SHA, "conclusion": "success", "head_repository": {"full_name": release.REPO}}
        moved = [{"object": {"sha": "new"}}, {"status": "ahead"}, build]
        api.side_effect = [*moved, [[]], []]
        with self.assertRaisesRegex(ValueError, "No existing reservation"):
            release.reserve(VERSION, self.directory)
        api.side_effect = [*moved, [[draft]], [tag], [tag], tag, draft]
        self.assertEqual((42, True), release.reserve(VERSION, self.directory))
        done = {**draft, "draft": False}
        api.side_effect = [*moved, tag, draft, done, tag, done]
        release.finish(self.directory, VERSION, checksum)
        api.side_effect = [*moved, tag, done]
        release.finish(self.directory, VERSION, checksum)
        self.assertEqual(1, sum("PATCH" in call.args for call in api.call_args_list))
        api.side_effect = [*moved, tag, {**done, "assets": []}]
        with self.assertRaisesRegex(ValueError, "changed"):
            release.finish(self.directory, VERSION, checksum)
        api.side_effect = [{"object": {"sha": "different-history"}}, {"status": "diverged"}]
        with self.assertRaisesRegex(ValueError, "advanced"):
            release.finish(self.directory, VERSION, checksum)

    @patch.dict(os.environ, GH_TOKEN="fake", GITHUB_ACTOR="owner")
    @patch("release.subprocess.run")
    @patch("release.read_registry")
    def test_partial_package_push_never_replaces_existing_bytes(self, read, push):
        index = json.dumps({"resources": [{"@id": release.FEED + "download/", "@type": "PackageBaseAddress/3.0.0"}]})
        data = [(self.directory / f"{p}.{VERSION}.nupkg").read_bytes() for p in release.PACKAGES]
        for retry, blob in [(False, data[0]), (True, b"conflict")]:
            read.side_effect = [index, blob]
            with self.assertRaisesRegex(ValueError, "conflict"):
                release.registry(self.directory, VERSION, True, retry)
            push.assert_not_called()
        read.side_effect = [index, data[0], None, data[2]]
        release.registry(self.directory, VERSION, True, True)
        push.assert_called_once()
        self.assertNotIn("fake", " ".join(push.call_args.args[0]))
        self.assertEqual("fake", push.call_args.kwargs["env"]["NUGET_API_KEY"])
        self.assertIn("Password=fake;", push.call_args.kwargs["env"]["NuGetPackageSourceCredentials_github"])
        self.assertIn("Sankrav.Identity.Client.1.2.0.nupkg", push.call_args.args[0][3])

    @patch.dict(os.environ, GITHUB_ACTOR="owner", GH_TOKEN="fake")
    @patch("release.request.build_opener")
    def test_registry_authentication_stays_on_original_request(self, opener):
        opener.return_value.open.return_value = io.BytesIO(b"archive")
        with self.assertRaisesRegex(ValueError, "source"):
            release.read_registry("https://example.com/download")
        opener.return_value.open.assert_not_called()
        release.read_registry(release.FEED + "index.json")
        req = opener.return_value.open.call_args.args[0]
        redirect = release.SafeRedirect().redirect_request(req, None, 302, "Found", {}, "https://example.com/asset")
        self.assertTrue(req.has_header("Authorization"))
        self.assertFalse(redirect.has_header("Authorization"))


if __name__ == "__main__":
    unittest.main()
