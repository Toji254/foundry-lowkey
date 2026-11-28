from __future__ import annotations

import pathlib
import tempfile
import unittest
from unittest.mock import patch

from lowkey import source_index


class SourceIndexCacheInvalidationTests(unittest.TestCase):
    def setUp(self):
        self.project_tmp = tempfile.TemporaryDirectory(prefix="lowkey-source-cache-project-")
        self.home_tmp = tempfile.TemporaryDirectory(prefix="lowkey-source-cache-home-")
        self.root = pathlib.Path(self.project_tmp.name)
        (self.root / "src").mkdir()
        (self.root / "foundry.toml").write_text('[profile.default]\nsrc = "src"\n', encoding="utf-8")
        (self.root / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.20; contract Vault { uint256 public value; function setValue(uint256 next) external { value = next; } }\n",
            encoding="utf-8",
        )
        self.home = pathlib.Path(self.home_tmp.name)
        self.home_patch = patch.object(pathlib.Path, "home", return_value=self.home)
        self.home_patch.start()

    def tearDown(self):
        self.home_patch.stop()
        self.project_tmp.cleanup()
        self.home_tmp.cleanup()

    def build(self):
        return source_index.build_source_index(self.root, use_cache=True)

    def test_repeated_index_uses_cache_then_source_edits_invalidate(self):
        first = self.build()
        second = self.build()
        self.assertEqual(first["cache"]["status"], "MISS")
        self.assertEqual(second["cache"]["status"], "HIT")
        self.assertEqual(first["schema_version"], source_index.CACHE_VERSION)

        source_file = self.root / "src" / "Vault.sol"
        source_file.write_text(
            "pragma solidity ^0.8.20; contract Vault { uint256 public value; function setValue(uint256 next) external { value = next + 1; } }\n",
            encoding="utf-8",
        )
        changed = self.build()
        self.assertEqual(changed["cache"]["status"], "MISS")
        repeated_changed = self.build()
        self.assertEqual(repeated_changed["cache"]["status"], "HIT")

    def test_added_and_removed_sources_invalidate_cached_graph(self):
        self.assertEqual(self.build()["cache"]["status"], "MISS")
        self.assertEqual(self.build()["cache"]["status"], "HIT")
        extra = self.root / "src" / "Oracle.sol"
        extra.write_text("pragma solidity ^0.8.20; contract Oracle { function price() external pure returns(uint256){return 1;} }", encoding="utf-8")
        added = self.build()
        self.assertEqual(added["cache"]["status"], "MISS")
        self.assertIn("Oracle", {item.get("name") for item in added["nodes"]})
        extra.unlink()
        removed = self.build()
        # The original content-addressed cache entry is safe to reuse because
        # the current full source/config fingerprint exactly matches it again.
        self.assertEqual(removed["cache"]["status"], "HIT")
        self.assertNotIn("Oracle", {item.get("name") for item in removed["nodes"]})

    def test_foundry_and_import_resolution_configuration_changes_invalidate(self):
        self.assertEqual(self.build()["cache"]["status"], "MISS")
        self.assertEqual(self.build()["cache"]["status"], "HIT")
        config = self.root / "foundry.toml"
        config.write_text('[profile.default]\nsrc = "src"\noptimizer = true\n', encoding="utf-8")
        self.assertEqual(self.build()["cache"]["status"], "MISS")
        self.assertEqual(self.build()["cache"]["status"], "HIT")
        (self.root / "remappings.txt").write_text("@local/=lib/local/src/\n", encoding="utf-8")
        self.assertEqual(self.build()["cache"]["status"], "MISS")

    def test_dependency_source_addition_and_removal_invalidate_cache(self):
        dependency_root = self.root / "lib" / "vendor"
        dependency_root.mkdir(parents=True)
        first = self.build()
        second = self.build()
        self.assertEqual(first["cache"]["status"], "MISS")
        self.assertEqual(second["cache"]["status"], "HIT")

        added = dependency_root / "IPriceOracle.sol"
        added.write_text(
            "pragma solidity ^0.8.20; interface IPriceOracle { function price() external view returns(uint256); }",
            encoding="utf-8",
        )
        after_add = self.build()
        self.assertEqual(after_add["cache"]["status"], "MISS")
        added.unlink()
        after_remove = self.build()
        self.assertEqual(after_remove["cache"]["status"], "HIT")

    def test_build_info_content_changes_invalidate_cache(self):
        build_info = self.root / "out" / "build-info"
        build_info.mkdir(parents=True)
        payload = build_info / "build.json"
        payload.write_text('{"solcVersion":"0.8.20","input":{}}', encoding="utf-8")
        first = self.build()
        self.assertEqual(first["cache"]["status"], "MISS")
        self.assertEqual(self.build()["cache"]["status"], "HIT")
        payload.write_text('{"solcVersion":"0.8.21","input":{}}', encoding="utf-8")
        changed = self.build()
        self.assertEqual(changed["cache"]["status"], "MISS")

    def test_cache_version_bump_changes_fingerprint(self):
        self.assertEqual(source_index.CACHE_VERSION, 26)
        self.assertEqual(self.build()["cache"]["status"], "MISS")
        payloads = list((self.home / ".cache" / "lowkey" / "source-index").glob("*.json"))
        self.assertTrue(payloads)
        import json
        self.assertTrue(all(json.loads(path.read_text())["cache_version"] == 26 for path in payloads))


if __name__ == "__main__":
    unittest.main()
