"""Offline tests for the source updater (no external network)."""
import hashlib
import io
import plistlib
import struct
import unittest
import zipfile
from sync import BUNDLE, build_source, choose_asset, mach_entitlements, read_bundle_metadata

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

if __name__ == "__main__":
    unittest.main()
