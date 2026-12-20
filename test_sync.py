"""Offline tests for the source updater (no external network)."""
import hashlib
import io
import plistlib
import struct
import unittest
import zipfile
from sync import BUNDLE, build_source, choose_asset, mach_entitlements, read_bundle_metadata, numeric_version

def fixture(bundle=BUNDLE, profile=False):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("Payload/AENHT.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": bundle,
            "CFBundleShortVersionString": "0.2.5",
            "CFBundleVersion": "34",
            "MinimumOSVersion": "18.0",
            "CFBundleExecutable": "AENHT",
            "NSFaceIDUsageDescription": "Unlocks the app when App Lock is on.",
        }))
        z.writestr("Payload/AENHT.app/AENHT", struct.pack("<IIIIIIII", 0xFEEDFACF, 0x100000c, 0, 2, 0, 0, 0, 0))
        if profile:
            z.writestr("Payload/AENHT.app/embedded.mobileprovision", b"private profile")
    return data.getvalue()

def release(data):
    return {"tag_name": "v0.2.5", "draft": False, "prerelease": False,
            "published_at": "2026-11-29T00:06:21Z", "assets": [{
                "name": "AENHT-0.2.5.ipa", "state": "uploaded",
                "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": "https://github.com/AtlanYuey/AENHT/releases/download/v0.2.5/AENHT-0.2.5.ipa"
            }]}

class TestUpdater(unittest.TestCase):
    def test_valid_ipa(self):
        data = fixture()
        rel = release(data)
        tag, asset = choose_asset(rel)
        self.assertEqual(tag, "v0.2.5")
        metadata = read_bundle_metadata(data)
        self.assertEqual(metadata[:3], ("0.2.5", "34", "18.0"))
        result = build_source(rel, asset, metadata, hashlib.sha256(data).hexdigest())
        self.assertTrue(result["nsfw"])
        app = result["apps"][0]
        self.assertEqual(app["bundleIdentifier"], BUNDLE)
        self.assertEqual(app["versions"][0]["size"], len(data))
        self.assertIn("NSFaceIDUsageDescription", app["appPermissions"]["privacy"])

    def test_blocks_private_or_wrong_app(self):
        with self.assertRaises(ValueError):
            read_bundle_metadata(fixture(profile=True))
        with self.assertRaises(ValueError):
            read_bundle_metadata(fixture(bundle="wrong.id"))

    def test_rejects_prerelease_or_wrong_url(self):
        rel = release(fixture())
        rel["prerelease"] = True
        with self.assertRaises(ValueError):
            choose_asset(rel)
        rel["prerelease"] = False
        rel["assets"][0]["browser_download_url"] = "https://example.org/app.ipa"
        with self.assertRaises(ValueError):
            choose_asset(rel)

    def test_entitlement_signature(self):
        xml = plistlib.dumps({"com.apple.developer.siri": True})
        blob = struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml
        sig = struct.pack(">IIIII", 0xFADE0CC0, 20 + len(blob), 1, 5, 20) + blob
        mh = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x100000c, 0, 2, 1, 16, 0, 0)
        lc = struct.pack("<IIII", 0x1d, 16, 48, len(sig))
        self.assertEqual(mach_entitlements(mh + lc + sig), {"com.apple.developer.siri"})

    def build(self, version, build, previous=None, privacy=None):
        data = fixture()
        rel = release(data)
        rel["tag_name"] = "v" + version
        asset = rel["assets"][0]
        asset["name"] = "AENHT-" + version + ".ipa"
        asset["browser_download_url"] = "https://github.com/AtlanYuey/AENHT/releases/download/v" + version + "/" + asset["name"]
        meta = (version, build, "18.0", privacy or {}, [])
        return build_source(rel, asset, meta, hashlib.sha256(data).hexdigest(), previous)

    def test_ryuksign_current_fields_and_history(self):
        old = self.build("0.2.9", "40")
        newest = self.build("0.2.10", "41", old)
        app = newest["apps"][0]
        self.assertEqual(app["bundleIdentifier"], BUNDLE)
        self.assertEqual([v["version"] for v in app["versions"]], ["0.2.10", "0.2.9"])
        current = app["versions"][0]
        for key, nested in [("version", "version"), ("versionDate", "date"),
                            ("versionDescription", "localizedDescription"),
                            ("buildVersion", "buildVersion"), ("downloadURL", "downloadURL"),
                            ("size", "size"), ("minOSVersion", "minOSVersion")]:
            self.assertEqual(app[key], current[nested])
        self.assertGreater(numeric_version("0.2.10"), numeric_version("0.2.9"))
        self.assertEqual(numeric_version("1.0.0"), numeric_version("1"))
        self.assertEqual(newest, self.build("0.2.10", "41", newest))

    def test_same_version_build_replaces_but_preserves_older_versions(self):
        previous = self.build("0.2.9", "40")
        previous = self.build("0.2.10", "41", previous)
        newest = self.build("0.2.10", "42", previous)
        self.assertEqual([(v["version"], v["buildVersion"]) for v in newest["apps"][0]["versions"]],
                         [("0.2.10", "42"), ("0.2.9", "40")])
        with self.assertRaises(ValueError):
            self.build("0.2.10", "39", newest)
        with self.assertRaises(ValueError):
            self.build("0.2.9", "43", newest)

    def test_changed_permissions_do_not_mix_incompatible_old_manifests(self):
        old = self.build("0.2.9", "40")
        newest = self.build("0.2.10", "41", old, {"NSFaceIDUsageDescription": "Unlock the app"})
        self.assertEqual(len(newest["apps"][0]["versions"]), 1)
        self.assertEqual(newest["apps"][0]["version"], "0.2.10")


    def test_upstream_release_notes_and_same_version_edits(self):
        data = fixture()
        rel = release(data)
        rel["body"] = "  ## Fixes\r\n\r\n- Fixed reader navigation.\r\n- 阅读器改进。\r\n"
        _, asset = choose_asset(rel)
        metadata = read_bundle_metadata(data)
        digest = hashlib.sha256(data).hexdigest()
        first = build_source(rel, asset, metadata, digest)
        app = first["apps"][0]
        notes = app["versionDescription"]
        self.assertEqual(notes, app["versions"][0]["localizedDescription"])
        self.assertTrue(notes.startswith("## Fixes\n\n- Fixed reader navigation.\n- 阅读器改进。"))
        self.assertTrue(notes.endswith("/releases/tag/v0.2.5"))
        rel["body"] = "Updated developer notes."
        edited = build_source(rel, asset, metadata, digest, first)
        self.assertEqual(edited["apps"][0]["version"], app["version"])
        self.assertEqual(edited["apps"][0]["buildVersion"], app["buildVersion"])
        self.assertTrue(edited["apps"][0]["versionDescription"].startswith("Updated developer notes."))
        rel["body"] = " \r\n "
        empty = build_source(rel, asset, metadata, digest, edited)
        self.assertIn("No changelog was provided upstream", empty["apps"][0]["versionDescription"])


if __name__ == "__main__":
    unittest.main()
