"""Runs the VM's script with stand-ins for the cluster, the disks and Azure.

A command that fails after half of its list must stop the script. Otherwise an app would be missing from a backup without a sign.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).parent.parent / "vm"
GIB = 1024**3
VERSION = "0" * 32

# Prints the first line and then fails, if the test asks for it with BROKEN and the command's arguments contain that text.
HALF_A_LIST = """
if [[ ${BROKEN_COMMAND:-} == NAME && "$*" == *"$BROKEN_ARGUMENT"* ]]; then
  /usr/bin/NAME "$@" | head -n 1
  exit 1
fi
exec /usr/bin/NAME "$@"
"""

STAND_INS = {
    "age": """
if [[ $1 == --encrypt ]]; then
  cat > "${@: -1}"
else
  cat "${@: -1}"
fi
""",
    "age-keygen": """
if [[ $1 == -o ]]; then
  echo key > "$2"
else
  echo recipient
fi
""",
    "blockdev": f"echo {GIB}",
    "curl": """
url=""
while (($# > 0)); do
  case $1 in
    -o) answer=$2 ;;
    https://*) url=$1 ;;
  esac
  shift
done
case $url in
  *comp=list)
    cp "$ROOT/listing.xml" "$answer"
    echo 200
    ;;
  *vault*)
    echo '{"value": "other", "id": "secrets/files-key/VERSION"}' > "$answer"
    echo 200
    ;;
  *files.example*)
    echo "$url" >> "$ROOT/uploads"
    echo 201
    ;;
  *) echo '{"access_token": "token"}' ;;
esac
""".replace("VERSION", VERSION),
    # Not the free room of the machine that runs the tests.
    "df": f"""
if [[ $1 == --output=used ]]; then
  printf 'Used\\n4096\\n'
else
  printf 'Avail\\n{50 * GIB}\\n'
fi
""",
    "dumpe2fs": f"printf 'Block count: {GIB // 4096}\\nBlock size: 4096\\n'",
    "findmnt": 'basename "${@: -1}"',
    "k3s": """
if [[ $2 == get ]]; then
  cat "$ROOT/volumes.json"
else
  echo "$4" >> "$ROOT/annotated"
fi
""",
    "losetup": 'echo "$ROOT/data/disks/${@: -1}.img"',
    "mountpoint": "exit 0",
    "stat": """
if [[ $* == *%b* ]]; then
  echo 1 1 1
else
  exec /usr/bin/stat "$@"
fi
""",
    "systemctl": 'echo "$*" >> "$ROOT/started"',
    "systemd-run": """
source=$(grep -o '[^ ]*:/source' <<< "$*")
target=$(grep -o '[^ =]*:/target' <<< "$*")
for app in "$@"; do
  if [[ $app == *:live ]]; then
    cp -R "${source%:/source}/${app%:live}" "${target%:/target}"
  fi
done
""",
}


@unittest.skipUnless(sys.platform == "linux", "The VM's script needs Linux")
class IncompleteListTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        for name in ("bin", "data/disks", "data/k3s", "data/products", "etc", "lib", "run"):
            (self.root / name).mkdir(parents=True)
        self.install_scripts()
        self.install_stand_ins()
        self.list_backups()
        self.list_volumes()

    def install_scripts(self):
        for source in SCRIPTS.glob("*.sh"):
            text = source.read_text()
            for old, new in {
                "/usr/local/lib/platform/": "/lib/",
                "/etc/platform/": "/etc/",
                "/data": "/data",
                "/run/": "/run/",
            }.items():
                text = text.replace(old, f"{self.root}{new}")
            text = text.replace("export PATH=", f"export PATH={self.root}/bin:")
            (self.root / "lib" / source.name).write_text(text)
        (self.root / "etc/settings.env").write_text(
            "CLUSTER=k3s\nFILES_URL=https://files.example\nIDENTITY_ID=id\nVAULT_URL=https://vault.example\n"
        )

    def install_stand_ins(self):
        halves = {name: HALF_A_LIST.replace("NAME", name) for name in ("awk", "basename", "cut", "find", "jq")}
        for name, body in (STAND_INS | halves).items():
            path = self.root / "bin" / name
            path.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n")
            path.chmod(0o755)

    def list_backups(self, *products):
        names = [f"{product}/20270101T000000Z-1Gi-{VERSION}.tar.gz.age" for product in products]
        blobs = "".join(f"<Blob><Name>{name}</Name></Blob>" for name in names)
        (self.root / "listing.xml").write_text(f"<EnumerationResults><Blobs>{blobs}</Blobs></EnumerationResults>")

    def list_volumes(self, *apps, made=True):
        items = []
        for app in apps:
            notes = {"platform.sankrav.com/disk": "1Gi", "platform.sankrav.com/copy": "live"}
            if made:
                notes["platform.sankrav.com/made"] = "2027-01-01"
            labels = {"platform.sankrav.com/product": app.split("/")[0]}
            metadata = {"name": app.replace("/", "-"), "labels": labels, "annotations": notes}
            items.append({"metadata": metadata, "spec": {"local": {"path": f"/data/products/{app}"}}})
        (self.root / "volumes.json").write_text(json.dumps({"items": items}))

    def make_folders(self, *apps):
        for app in apps:
            folder = self.root / "data/products" / app
            folder.mkdir(parents=True)
            (folder / "file").write_text("content")
            with open(self.root / f"data/disks/{folder.parent.name}.img", "w") as image:
                image.truncate(GIB)

    def run_script(self, *arguments, broken=("", "")):
        environment = os.environ | {"ROOT": str(self.root), "BROKEN_COMMAND": broken[0], "BROKEN_ARGUMENT": broken[1]}
        command = ["bash", str(self.root / "lib/platform.sh"), *arguments]
        return subprocess.run(command, env=environment, capture_output=True, text=True, check=False)

    def uploads(self):
        path = self.root / "uploads"
        return path.read_text().splitlines() if path.exists() else []

    def test_saves_complete_lists(self):
        self.list_volumes("other/web", "shop/broker", "shop/web")
        self.make_folders("other/web", "shop/broker", "shop/web")
        result = self.run_script("save-files")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.uploads()), 2)
        self.assertTrue((self.root / "data/last-save-files").exists())

    def test_works_without_any_product(self):
        for command in ("save-files", "prepare-folders"):
            result = self.run_script(command)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.uploads(), [])
        self.assertTrue((self.root / "data/last-save-files").exists())

    def test_saves_nothing_from_half_a_list(self):
        self.list_volumes("other/web", "shop/broker", "shop/web")
        self.make_folders("other/web", "shop/broker", "shop/web")
        self.list_backups("other", "shop")
        lists = {
            "volumes": ("jq", "platform.sankrav.com/product"),
            "products": ("cut", "-f1 "),
            "volumes of a product": ("awk", "product=shop"),
            "apps of a product": ("cut", "-f2"),
            "folders on a disk": ("find", "products/shop -mindepth"),
            "disks": ("basename", "other.img"),
            "products with a backup": ("cut", "-d/"),
        }
        for name, broken in lists.items():
            with self.subTest(name):
                result = self.run_script("save-files", broken=broken)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual([url for url in self.uploads() if "/shop/" in url], [])
                self.assertFalse((self.root / "data/last-save-files").exists())

    def test_keeps_the_mark_of_a_restored_disk(self):
        self.list_volumes("shop/broker", "shop/web", made=False)
        self.make_folders("shop/broker")
        mark = self.root / "data/disks/shop.restored"
        mark.touch()
        for broken in (("", ""), ("jq", "platform.sankrav.com/product"), ("awk", "product=shop"), ("cut", "-f2")):
            with self.subTest(broken):
                result = self.run_script("prepare-folders", broken=broken)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(mark.exists())
                self.assertFalse((self.root / "data/products/shop/web").exists())
                self.assertFalse((self.root / "annotated").exists())

    def test_accepts_a_complete_restored_disk(self):
        self.list_volumes("shop/broker", "shop/web", made=False)
        self.make_folders("shop/broker", "shop/web")
        mark = self.root / "data/disks/shop.restored"
        mark.touch()
        result = self.run_script("prepare-folders")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(mark.exists())

    def test_makes_no_disk_when_the_volumes_cannot_be_checked(self):
        self.list_volumes("shop/broker", "shop/web")
        result = self.run_script("prepare-folders", broken=("awk", "$6"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list((self.root / "data/disks").iterdir()), [])

    def test_releases_nothing_from_half_a_list(self):
        self.make_folders("other/web", "shop/broker", "shop/web")
        hold = self.root / "data/on-hold"
        hold.touch()
        every_app = ["other/web", "shop/broker", "shop/web"]
        # The third product has a backup but no disk, which half a list would hide.
        cases = {
            "disks": (("basename", "other.img"), ["other/web"], ["other"]),
            "folders on a disk": (("find", "products/shop -mindepth"), ["other/web", "shop/broker"], ["other"]),
            "products with a backup": (("cut", "-d/"), every_app, ["other", "third"]),
        }
        for name, (broken, apps, backups) in cases.items():
            with self.subTest(name):
                self.list_backups(*backups)
                self.assertNotEqual(self.run_script("release", *apps, broken=broken).returncode, 0)
                self.assertTrue(hold.exists())
                self.assertFalse((self.root / "started").exists())

    def test_releases_when_every_list_is_complete(self):
        self.make_folders("other/web", "shop/broker", "shop/web")
        self.list_backups("other", "shop")
        hold = self.root / "data/on-hold"
        hold.touch()
        result = self.run_script("release", "other/web", "shop/broker", "shop/web")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(hold.exists())


if __name__ == "__main__":
    unittest.main()
