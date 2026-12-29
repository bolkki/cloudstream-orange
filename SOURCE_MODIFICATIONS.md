# Corresponding source and modifications

This project is an unofficial personal modification of recloudstream/cloudstream. Each pre-release tag points to the exact upstream source commit corresponding to the published APK. The patch script in this repository is the reproducible implementation of the changes and signing/packaging steps.

Source-level equivalents of the changes:

- In Android resources, adjust the value of colorPrimaryOrange and the literal orange in OverlayPrimaryColorOrange from #CE8500 to #F74008.
- In the CloudStreamPrimaryColor enum in the CloudStream theme package, replace the orange value 0xFFCE8500 with 0xFFF74008.
- In InAppUpdater.kt, set the updater's GitHub user and repository constants to the dedicated Orange repository. The endpoints remain the GitHub releases list and lightweight pre-release tag-ref API. The binary patch changes only the two exact strings and keeps the DEX string-data item size and ordering; optional URI fragments preserve length and are not transmitted in HTTP requests.
- Application ID, version name, version code, original functionality and update-install mechanism are unchanged.

The upstream source and original license are available at https://github.com/recloudstream/cloudstream . The public pre-release tag in your repository provides the exact source revision for the APK; the patch script supplies the changes. Retain the applicable upstream license and notices. No private signing material is included.
