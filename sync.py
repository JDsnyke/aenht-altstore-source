#!/usr/bin/env python3
"""Generate an AltStore Classic source from the official stable upstream IPA.

Does not execute, re-sign, alter or redistribute the upstream binary.
Checks the GitHub asset size/digest, extracts the app metadata from Info.plist,
and reads Mach-O code signature entitlements from the app and its extensions.
If a release is incomplete or metadata is inconsistent, leave the previous
committed source alone, so a subsequent scheduled run can retry safely.
"""
import hashlib
import io
import json
import os
import plistlib
import re
import struct
import subprocess
import urllib.request
import zipfile
from pathlib import Path

UPSTREAM = "AtlanYuey/AENHT"
REPO = "JDsnyke/aenht-altstore-source"
SOURCE_URL = "https://raw.githubusercontent.com/" + REPO + "/main/source.json"
ICON_URL = "https://raw.githubusercontent.com/" + UPSTREAM + "/main/docs/images/icon.png"
BUNDLE = "com.atlanyuey.ENHentai"
MAX_SIZE = 512 * 1024 * 1024
EXCLUDED_ENTITLEMENTS = {"application-identifier", "com.apple.developer.team-identifier", "com.app.developer.team-identifier"}


def latest_release():
    return json.loads(subprocess.check_output(
        ["gh", "api", "repos/" + UPSTREAM + "/releases/latest"], text=True
    ))


def choose_asset(release):
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"v?\d+(?:\.\d+){1,3}", tag):
        raise ValueError("Expected a stable numeric release tag")
    assets = [a for a in release["assets"] if a["name"].lower().endswith(".ipa")
              and a["state"] == "uploaded"]
    if len(assets) != 1:
        raise ValueError("Expected exactly one fully uploaded stable IPA")
    asset = assets[0]
    prefix = "https://github.com/" + UPSTREAM + "/releases/download/" + tag + "/"
    if not asset["browser_download_url"].startswith(prefix):
        raise ValueError("Unexpected download host or release path")
    if not 0 < asset["size"] <= MAX_SIZE:
        raise ValueError("Unexpected IPA size")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or ""):
        raise ValueError("GitHub did not provide a SHA-256 asset digest")
    return tag, asset


def download_verified(asset):
    req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "AENHT-AltStore-source-sync/1.0"})
    with urllib.request.urlopen(req, timeout=90) as response:
        data = response.read(asset["size"] + 1)
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != asset["size"] or "sha256:" + digest != asset["digest"]:
        raise ValueError("Official asset did not match GitHub size/digest")
    return data, digest


def mach_entitlements(data):
    """Read XML entitlement slots from Mach-O signatures without running code."""
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"):
        endian = ">" if magic.startswith(b"\xca") else "<"
        fat64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
        count = struct.unpack_from(endian + "I", data, 4)[0]
        if not 1 <= count <= 64:
            raise ValueError("Invalid universal Mach-O architecture count")
        found = set()
        for i in range(count):
            pos = 8 + i * (32 if fat64 else 20)
            off, size = struct.unpack_from(endian + ("QQ" if fat64 else "II"), data, pos + 8)
            if off + size > len(data) or size <= 0:
                raise ValueError("Invalid Mach-O architecture slice")
            found.update(mach_entitlements(data[off:off + size]))
        return found

    magics = {
        b"\xcf\xfa\xed\xfe": ("<", 32), b"\xce\xfa\xed\xfe": ("<", 28),
        b"\xfe\xed\xfa\xcf": (">", 32), b"\xfe\xed\xfa\xce": (">", 28),
    }
    if magic not in magics:
        raise ValueError("App executable is not a recognized Mach-O")
    endian, header_size = magics[magic]
    ncmds, sizeofcmds = struct.unpack_from(endian + "II", data, 16)
    if header_size + sizeofcmds > len(data) or ncmds > 100000:
        raise ValueError("Invalid Mach-O load commands")
    pos = header_size
    entitlements = set()
    for _ in range(ncmds):
        cmd, length = struct.unpack_from(endian + "II", data, pos)
        if length < 8 or pos + length > header_size + sizeofcmds:
            raise ValueError("Invalid Mach-O load command")
        if cmd == 0x1D:
            off, size = struct.unpack_from(endian + "II", data, pos + 8)
            if off + size > len(data):
                raise ValueError("Invalid embedded code signature")
            sig = data[off:off + size]
            if size:
                sigmagic, siglen, count = struct.unpack_from(">III", sig)
                if sigmagic != 0xFADE0CC0 or siglen > size or 12 + count * 8 > siglen:
                    raise ValueError("Invalid code signature superblob")
                xml_found = der_found = False
                for j in range(count):
                    slot, bloboff = struct.unpack_from(">II", sig, 12 + j * 8)
                    if slot not in (5, 7):
                        continue
                    blobmagic, bloblen = struct.unpack_from(">II", sig, bloboff)
                    if bloblen < 8 or bloboff + bloblen > siglen:
                        raise ValueError("Invalid entitlement blob")
                    if slot == 5 and blobmagic == 0xFADE7171:
                        xml_found = True
                        entitlements.update(plistlib.loads(sig[bloboff + 8:bloboff + bloblen]).keys())
                    elif slot == 7:
                        der_found = True
                if der_found and not xml_found:
                    raise ValueError("DER-only entitlements require manual review")
        pos += length
    return entitlements - EXCLUDED_ENTITLEMENTS


def read_bundle_metadata(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = set(archive.namelist())
        roots = sorted(n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n))
        if len(roots) != 1:
            raise ValueError("Expected one iOS app in IPA")
        root = roots[0]
        if any(n.endswith("/embedded.mobileprovision") for n in names):
            raise ValueError("Unexpected embedded provisioning profile; do not publish signed/private assets")
        extensions = sorted(n for n in names if n.startswith(root.rsplit("/", 1)[0] + "/")
                            and re.search(r"\.appex/Info\.plist$", n))
        info = plistlib.loads(archive.read(root))
        if info.get("CFBundleIdentifier") != BUNDLE:
            raise ValueError("Unexpected bundle identifier")
        privacy = {}
        entitlements = set()
        for p in [root, *extensions]:
            item = plistlib.loads(archive.read(p))
            privacy.update({k: v for k, v in item.items()
                            if k.endswith("UsageDescription") and isinstance(v, str)})
            executable = item["CFBundleExecutable"]
            if not executable or "/" in executable:
                raise ValueError("Invalid app executable name")
            entitlements.update(mach_entitlements(archive.read(p.rsplit("/", 1)[0] + "/" + executable)))
        version = str(info["CFBundleShortVersionString"])
        build = str(info["CFBundleVersion"])
        min_os = str(info["MinimumOSVersion"])
        if not all(re.fullmatch(r"\d+(?:\.\d+)*", v) for v in (version, build, min_os)):
            raise ValueError("Unexpected version/build/minimum OS format")
        return version, build, min_os, dict(sorted(privacy.items())), sorted(entitlements)


def numeric_version(value):
    """Compare marketing/build versions numerically, as RyukSign does."""
    if not isinstance(value, str) or not re.fullmatch(r"\d+(?:\.\d+)*", value):
        raise ValueError("Invalid numeric version: " + repr(value))
    parts = [int(part) for part in value.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def merge_version_history(latest, permissions, previous):
    """Keep one verified entry per marketing version, latest first.

    Same-version rebuilds replace the old entry (which might have the same
    mutable upstream asset URL). If app permissions change, old manifests stay
    archived under their GitHub release; omit incompatible historical entries
    from the current AltStore source.
    """
    if previous is None:
        return [latest]
    apps = previous.get("apps", [])
    if len(apps) != 1 or apps[0].get("bundleIdentifier") != BUNDLE:
        raise ValueError("Previous source has unexpected app identity")
    app = apps[0]
    versions = app.get("versions") or []
    current = numeric_version(latest["version"])
    current_build = numeric_version(latest["buildVersion"])
    if versions:
        prior = max(versions, key=lambda v: (
            numeric_version(v["version"]), numeric_version(v["buildVersion"])))
        prior_version = numeric_version(prior["version"])
        if current < prior_version or (
            current == prior_version and current_build < numeric_version(prior["buildVersion"])
        ):
            raise ValueError("Upstream version/build regressed; preserving existing source")
    if app.get("appPermissions") != permissions:
        return [latest]
    history = {}
    for old in versions:
        key = numeric_version(old["version"])
        if key >= current or old["downloadURL"] == latest["downloadURL"]:
            continue
        if key not in history or numeric_version(old["buildVersion"]) > numeric_version(history[key]["buildVersion"]):
            history[key] = old
    return [latest] + [history[key] for key in sorted(history, reverse=True)]


def upstream_changelog(release, version):
    """Use the developer's published release notes, not synthetic changelogs."""
    body = release.get("body")
    notes = body.replace("\r\n", "\n").replace("\r", "\n").strip() if isinstance(body, str) else ""
    if not notes:
        notes = "Official stable AENHT " + version + " release. No changelog was provided upstream."
    return notes + "\n\nUpstream release: https://github.com/" + UPSTREAM + "/releases/tag/" + release["tag_name"]


def build_source(release, asset, metadata, digest, previous=None):
    version, build, min_os, privacy, entitlements = metadata
    if release["tag_name"].removeprefix("v") != version:
        raise ValueError("Release tag does not match IPA marketing version")
    latest = {
        "version": version,
        "buildVersion": build,
        "date": release["published_at"],
        "downloadURL": asset["browser_download_url"],
        "size": asset["size"],
        "sha256": digest,
        "minOSVersion": min_os,
        "localizedDescription": upstream_changelog(release, version),
    }
    permissions = {"entitlements": entitlements, "privacy": privacy}
    versions = merge_version_history(latest, permissions, previous)
    return {
        "name": "AENHT (Unofficial)",
        "identifier": "io.github.jdsnyke.aenht-source",
        "sourceURL": SOURCE_URL,
        "subtitle": "Tracks official stable releases",
        "description": "An independently maintained RyukSign and AltStore Classic source. IPA files are downloaded directly from the original AENHT GitHub releases. For adults only.",
        "iconURL": ICON_URL,
        "website": "https://github.com/" + REPO,
        "nsfw": True,
        "apps": [{
            "name": "AENHT",
            "bundleIdentifier": BUNDLE,
            "developerName": "AtlanYuey",
            "localizedDescription": "Native iOS and iPadOS reader. Unofficial source; for adults aged 18 and over only.",
            "iconURL": ICON_URL,
            "category": "entertainment",
            # RyukSign's own official app-repo.json exposes these legacy fields
            # as well as versions[]. Keep both representations synchronized.
            "version": latest["version"],
            "buildVersion": latest["buildVersion"],
            "versionDate": latest["date"],
            "versionDescription": latest["localizedDescription"],
            "downloadURL": latest["downloadURL"],
            "size": latest["size"],
            "minOSVersion": latest["minOSVersion"],
            "versions": versions,
            "appPermissions": permissions,
        }],
        "news": [],
    }


def main():
    release = latest_release()
    tag, asset = choose_asset(release)
    ipa, digest = download_verified(asset)
    metadata = read_bundle_metadata(ipa)
    target = Path("source.json")
    previous = json.loads(target.read_text(encoding="utf-8")) if target.exists() else None
    source = build_source(release, asset, metadata, digest, previous)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(source, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(target)
    print("Verified", tag, "build", metadata[1], "SHA-256", digest)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write("tag=" + tag + "\n")


if __name__ == "__main__":
    main()
