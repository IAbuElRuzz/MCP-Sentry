import tempfile
import unittest
from pathlib import Path

from mcpsentry import __version__
from scripts.release_notes import check_versions, section

CHANGELOG = """# Changelog

## Unreleased — next

- Pending work.

## 0.8.0

- First entry.
- Second entry.

## 0.7.0

- Older.
"""


class ReleaseNotesTests(unittest.TestCase):
    def test_extracts_only_the_requested_section(self):
        self.assertEqual(section(CHANGELOG, "0.8.0"), "- First entry.\n- Second entry.\n")

    def test_last_section(self):
        self.assertEqual(section(CHANGELOG, "0.7.0"), "- Older.\n")

    def test_missing_empty_or_partial_versions_are_refused(self):
        for text, version in ((CHANGELOG, "0.9.0"), (CHANGELOG, "0.8"), ("## 1.0.0\n\n## 0.9.0\n\n- x\n", "1.0.0")):
            with self.subTest(version=version), self.assertRaises(ValueError):
                section(text, version)

    def test_repository_versions_agree(self):
        check_versions("v" + __version__)

    def test_tag_mismatch_and_malformed_tags_are_refused(self):
        for tag in ("v99.0.0", __version__, "v" + __version__ + "; echo x", ""):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                check_versions(tag)

    def test_package_and_project_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "pyproject.toml"
            project.write_text('[project]\nversion = "0.0.1"\n')
            with self.assertRaises(ValueError):
                check_versions("v" + __version__, project)


if __name__ == "__main__":
    unittest.main()
