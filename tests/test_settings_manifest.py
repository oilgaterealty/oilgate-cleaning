import json
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts.check_settings_manifest import validate_settings_manifest

REPO_ROOT = Path(__file__).resolve().parent.parent


class SettingsManifestCheckTests(unittest.TestCase):
    def _make_fixture(self):
        tmp = Path(tempfile.mkdtemp(prefix="oilgate-cleaning-settings-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        for rel in (
            "settings.manifest.json",
            "deploy/coolify-candidate.json",
            "backend/config.example.env",
            "backend/asgi.py",
            "backend/server.py",
        ):
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)
        return tmp

    def test_repo_passes_pre_release_settings_check(self):
        result = validate_settings_manifest(REPO_ROOT)
        self.assertEqual(result["errors"], [])
        self.assertTrue(result["ok"])

    def test_rejects_null_binding_fields_in_coolify_candidate(self):
        tmp = self._make_fixture()
        candidate_path = tmp / "deploy" / "coolify-candidate.json"
        data = json.loads(candidate_path.read_text(encoding="utf-8"))
        data["application_uuid"] = None
        data["candidate_hostname"] = None
        candidate_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        result = validate_settings_manifest(tmp, tracked_files=[])
        self.assertFalse(result["ok"])
        self.assertTrue(any("null binding fields" in err for err in result["errors"]))

    def test_rejects_incompatible_reverse_proxy_headers_against_asgi_policy(self):
        tmp = self._make_fixture()
        candidate_path = tmp / "deploy" / "coolify-candidate.json"
        data = json.loads(candidate_path.read_text(encoding="utf-8"))
        data["reverse_proxy_headers"]["strip_other_forwarded_headers"] = False
        data["reverse_proxy_headers"]["allowed_forwarded_headers"] = [
            "X-Forwarded-Proto",
            "X-Forwarded-For",
        ]
        candidate_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        result = validate_settings_manifest(tmp, tracked_files=[])
        self.assertFalse(result["ok"])
        self.assertTrue(any("strip_other_forwarded_headers=true" in err for err in result["errors"]))
        self.assertTrue(any("X-Forwarded-Proto" in err for err in result["errors"]))

    def test_rejects_tracked_dotenv_file(self):
        tmp = self._make_fixture()
        result = validate_settings_manifest(tmp, tracked_files=[".env"])
        self.assertFalse(result["ok"])
        self.assertTrue(any(".env" in err for err in result["errors"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
