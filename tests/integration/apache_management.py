"""Exercise the exact embedded Apache helper against temporary site files."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


HEADER = Path(__file__).resolve().parents[2] / "src/transport/ApacheManagementHelper.h"
SCRIPT = HEADER.read_text().split('R"PY(', 1)[1].split(')PY"', 1)[0]
HELPER = {"__name__": "apache_management_test"}
exec(compile(SCRIPT, str(HEADER), "exec"), HELPER)

ORIGINAL = (b"<VirtualHost *:443>\n"
            b'  ProxyPass "/api/" "http://127.0.0.1:8000/" retry=3\n'
            b"  ProxyPassReverse /api/ http://127.0.0.1:8000/\n"
            b"  DocumentRoot /srv/web\n"
            b"</VirtualHost>\n")


class ApacheManagement(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "sites-enabled").mkdir()
        (self.root / "sites-available").mkdir()
        self.site = self.root / "sites-available" / "test.conf"
        self.site.write_bytes(ORIGINAL)
        self.site.chmod(0o640)
        (self.root / "sites-enabled" / "test.conf").symlink_to(self.site)
        state = self.root / "history"
        state.mkdir(mode=0o700)
        settings = patch.dict(HELPER, ROOT=self.root, STATE=state,
                              root_owned=lambda path: path.stat(follow_symlinks=False))
        settings.start()
        self.addCleanup(settings.stop)
        self.edit = {"line": 2, "old": "http://127.0.0.1:8000/",
                     "new": "http://127.0.0.1:9000/"}
        self.request = {"site": "test.conf", "digest": hashlib.sha256(ORIGINAL).hexdigest(),
                        "edits": [self.edit, dict(self.edit, line=3)]}

    def test_apply_and_backup(self):
        commands = []
        with patch.dict(HELPER, command=lambda *args: commands.append(args)):
            result = HELPER["apply_site"](self.request)
        self.assertEqual(self.site.read_bytes(), ORIGINAL.replace(b":8000/", b":9000/"))
        self.assertEqual(self.site.stat().st_mode & 0o777, 0o640)
        self.assertTrue((self.root / "sites-enabled" / "test.conf").is_symlink())
        self.assertEqual(Path(result["backup"]).read_bytes(), ORIGINAL)
        self.assertEqual([args[1] for args in commands],
                         ["configtest", "is-active", "configtest", "reload", "is-active"])

    def test_rolls_back_after_candidate_fails_validation(self):
        def command(*args):
            if args[1] == "configtest" and b":9000/" in self.site.read_bytes():
                raise RuntimeError("configtest failed")

        with patch.dict(HELPER, command=command), self.assertRaisesRegex(RuntimeError, "restored"):
            HELPER["apply_site"](self.request)
        self.assertEqual(self.site.read_bytes(), ORIGINAL)

    def test_rejects_stale_file_and_non_upstream_edits(self):
        with self.assertRaisesRegex(ValueError, "changed"):
            HELPER["apply_site"](dict(self.request, digest="old"))
        with self.assertRaisesRegex(ValueError, "single-line"):
            HELPER["patch_text"](ORIGINAL, [dict(self.edit, line=4)])
        with self.assertRaisesRegex(ValueError, "literal"):
            HELPER["patch_text"](ORIGINAL, [dict(self.edit, new="file:///etc/passwd")])
        self.assertEqual(self.site.read_bytes(), ORIGINAL)

    def test_disallows_symlinks_outside_site_directories(self):
        destination = self.root / "external.conf"
        destination.write_bytes(ORIGINAL)
        (self.root / "sites-enabled" / "outside.conf").symlink_to(destination)
        with self.assertRaisesRegex(ValueError, "outside"):
            HELPER["site_path"]("outside.conf")

    def test_module_reload_rolls_back_new_links_only(self):
        available = self.root / "mods-available"
        enabled = self.root / "mods-enabled"
        available.mkdir()
        enabled.mkdir()
        for module in ("proxy", "proxy_http", "headers"):
            (available / f"{module}.load").touch()
        (enabled / "headers.load").symlink_to(available / "headers.load")

        def command(*args):
            if args[0] == HELPER["A2ENMOD"]:
                self.assertEqual(args[1:], ("proxy_http",))
                for module in ("proxy", "proxy_http"):
                    (enabled / f"{module}.load").symlink_to(available / f"{module}.load")
            elif args[1] == "reload" and (enabled / "proxy_http.load").exists():
                raise RuntimeError("reload failed")

        with patch.dict(HELPER, command=command), self.assertRaisesRegex(RuntimeError, "restored"):
            HELPER["enable_modules"]({"modules": ["proxy_http"]})
        self.assertEqual({entry.name for entry in enabled.iterdir()}, {"headers.load"})


if __name__ == "__main__":
    unittest.main()
