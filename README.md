# AENHT AltStore Source (unofficial)

An independently maintained, adults-only RyukSign and AltStore Classic source tracking the official stable [AENHT](https://github.com/AtlanYuey/AENHT) releases. This project is not affiliated with AENHT or AltStore, and it does not repackage or distribute the IPA itself.

## Add to RyukSign or AltStore Classic

In RyukSign, open Sources and add the URL below, then refresh. In AltStore Classic, use Browse → Sources → +:

```
https://raw.githubusercontent.com/JDsnyke/aenht-altstore-source/main/source.json
```

[Open AltStore](altstore://source?url=https%3A%2F%2Fraw.githubusercontent.com%2FJDsnyke%2Faenht-altstore-source%2Fmain%2Fsource.json)

## Automatic updates

The GitHub Actions workflow runs every six hours and can be launched manually from Actions. It downloads the original stable IPA, checks the official GitHub SHA-256 and size, extracts the version, bundle identifier, minimum OS, and permissions, and regenerates `source.json` only after validation. Each newly detected stable upstream version gets a GitHub Release with the source JSON attached. The source publishes both top-level version metadata and the modern newest-first `versions` array, matching RyukSign's official source format. Versions and build numbers are read from the actual IPA, not guessed. The official GitHub release notes populate both `versionDescription` and `versions[].localizedDescription`, retaining the original language and source link. Edits to upstream release notes are synchronized without inventing new app versions. Previously verified compatible versions remain selectable, while each marketing version appears only once; if permissions change, older snapshots remain available in archived GitHub releases. Version/build regressions are rejected. The app itself is downloaded directly from upstream; development/prerelease builds are excluded.

When nothing changes, a monthly activity marker is maintained to reduce the risk of GitHub disabling an inactive scheduled workflow. GitHub schedules are best-effort. RyukSign compares the numeric marketing version (`CFBundleShortVersionString`) when checking for an app update. A same-version rebuild updates its real build number and metadata, but RyukSign may not notify for that build alone. The source never invents a version number. Signing and installing remain the responsibility of the user's signing app and certificate.

## Attribution

All rights to the application and original icon remain with the original AENHT contributors. Upstream repository: https://github.com/AtlanYuey/AENHT. Source manifest and updater are independent; users should review the permissions and upstream release independently.

18+ only. No explicit images or material are hosted here.
