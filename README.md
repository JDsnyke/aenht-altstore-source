# AENHT AltStore Source (unofficial)

An independently maintained, adults-only AltStore Classic source tracking the official stable [AENHT](https://github.com/AtlanYuey/AENHT) releases. This project is not affiliated with AENHT or AltStore, and it does not repackage or distribute the IPA itself.

## Add to AltStore Classic

Paste this source URL into AltStore → Browse → Sources → +:

```
https://raw.githubusercontent.com/JDsnyke/aenht-altstore-source/main/source.json
```

[Open AltStore](altstore://source?url=https%3A%2F%2Fraw.githubusercontent.com%2FJDsnyke%2Faenht-altstore-source%2Fmain%2Fsource.json)

## Automatic updates

The GitHub Actions workflow runs every six hours and can be launched manually from Actions. It downloads the original stable IPA, checks the official GitHub SHA-256 and size, extracts the version, bundle identifier, minimum OS, and permissions, and regenerates `source.json` only after validation. Each upstream version gets a GitHub Release with the source JSON attached. The app itself is downloaded directly from upstream; development/prerelease builds are excluded.

When nothing changes, a monthly activity marker is maintained to reduce the risk of GitHub disabling an inactive scheduled workflow. GitHub schedules are best-effort. Compatible iOS devices can check for new versions from AltStore. Signing and refreshing remain the responsibility of AltStore Classic and the user's Apple account.

## Attribution

All rights to the application and original icon remain with the original AENHT contributors. Upstream repository: https://github.com/AtlanYuey/AENHT. Source manifest and updater are independent; users should review the permissions and upstream release independently.

18+ only. No explicit images or material are hosted here.
