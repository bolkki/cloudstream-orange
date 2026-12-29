# Corresponding source and modifications

This project is an unofficial personal modification of recloudstream/cloudstream. Each annotated pre-release tag records the exact upstream source commit corresponding to the published APK and points to an existing commit of this Orange patch repository. The patch script in this repository is the reproducible implementation of the changes and signing/packaging steps.

Source-level equivalents of the changes:

- In Android resources, adjust the value of colorPrimaryOrange and the literal orange in OverlayPrimaryColorOrange from #CE8500 to #F74008.
- In the CloudStreamPrimaryColor enum in the CloudStream theme package, replace the orange value 0xFFCE8500 with 0xFFF74008.
- In InAppUpdater.kt, set the updater's GitHub user and repository constants to the dedicated Orange repository. The endpoints remain the GitHub releases list and pre-release tag-ref API. The APK's assets/git-hash.txt is set to the first seven characters of the Orange annotated tag object SHA, which is the identifier returned by that API. The original source revision stays in META-INF/version-control-info.textproto. The legacy binary patch changes the two exact strings and keeps the DEX string-data item size and ordering; optional URI fragments preserve length and are not transmitted in HTTP requests.
- The Compose interface uses a separate GithubReleases singleton in the main app updater. The two repository prefix construction branches in getRelease and the repository prefix in getSha now reuse the Orange endpoint, preserving the original tag/latest suffix, coroutine flow and DEX code sizes. Patch generation checks the singleton caller and instruction patterns and refuses unexpected layouts.
- Application ID, version name, version code, original functionality and update-install mechanism are unchanged.

The upstream source and original license are available at https://github.com/recloudstream/cloudstream . The annotated tag message and release notes provide the exact upstream source revision; the tagged Orange automation commit supplies the patch script. Retain the applicable upstream license and notices. No private signing material is included.
