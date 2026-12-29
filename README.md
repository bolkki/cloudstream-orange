# CloudStream Orange updater (unofficial)

<!-- cloudstream-orange-updater-kit-v1 -->

**Dedicated update channel:** https://github.com/bolkki/cloudstream-orange

This kit connects the existing prerelease in-app updater to a dedicated public GitHub release channel. It checks upstream every six hours, downloads the official APK, verifies its pinned upstream signing certificate, safely applies the orange theme, AMOLED aerogel menu treatment and custom update endpoints, signs with the existing Orange certificate, independently verifies with Android SDK apksigner and zipalign, and publishes one prerelease APK. It refuses unexpected changes in the relevant compiled resources or DEX code.

## One-time Windows setup

1. Extract this kit to a folder. Download your previously saved **CloudStream_Orange_Signing_Kit.zip** into the same folder or note its path. Do **not** extract it to a Git repository or share it.
2. Install Git, Python 3 and GitHub CLI if needed. In PowerShell:
   - `winget install --id Git.Git -e`
   - `winget install --id GitHub.cli -e`
   - `winget install --id Python.Python.3.12 -e`
   Close and reopen PowerShell if installed tools aren't found.
3. Open PowerShell in the extracted folder. Run:

   ```powershell
   py setup.py --signing-kit ".\CloudStream_Orange_Signing_Kit.zip"
   ```

   The setup will prompt you to sign in to GitHub if necessary. It will ask you to explicitly authorize creation of a public repository under your authenticated account and storage of your signing key in GitHub Actions secrets. The private key and password will **not** be committed. It creates the repository `bolkki/cloudstream-orange`, copies only the approved public automation files, configures the secrets and starts the first build. It refuses to create another repository or use another account.

   The dedicated repository name is fixed to `bolkki/cloudstream-orange` to match your bootstrap APK.

4. Open the Actions URL the setup prints and wait for the first job to finish successfully. Open that repository's **Releases → CloudStream Orange prerelease** and download the APK. This is the first updater-enabled build. Install it over your existing signed Orange build; Android may require you to allow installations from that source. Back up app data first. Do not uninstall unless Android actually rejects the update, and investigate any signer mismatch.
5. In CloudStream, enable its existing app update preference/check for updates. When official upstream publishes a new verified prerelease, a patched copy should appear in your update channel after the scheduled job runs. The Android package installer may still require confirmation.

The public repository is necessary for the existing updater's unauthenticated GitHub API calls. The private signing secret stays in GitHub Actions; anyone with write/admin access to the repository can potentially alter the workflow to use or expose its secrets, so never give untrusted users write access. Keep the signing kit privately backed up. No root is required.

## How the update channel works

The workflow checks the official lightweight pre-release tag, validates the APK's embedded source revision, and checks whether that revision is already published. It downloads the official APK and patches the two resource colors, one orange theme enum constant, two legacy updater URL strings, the three newer Compose updater URL-construction paths, the AMOLED aerogel surface and dialog patches, and the embedded updater revision. It retains the package ID and version code. The final APK is signed with the certificate used by the 4.9.1-PRE Orange edition and checked using apksigner and zipalign. The custom annotated pre-release tag points to the Orange automation commit already in this repository, records the exact upstream commit, and supplies the identifier embedded in the APK's git-hash asset. The original source revision remains unchanged in APK metadata and is recorded in the release notes. The only APK is the verified Orange build. No signing keys are embedded in the app.

A new commit can have the same semantic version; CloudStream's existing prerelease updater checks seven-character tag hashes. The first automated Orange build has its own identifier, so a previously installed bootstrap may offer a same-version update once. The scheduled workflow may be delayed by GitHub and can be disabled after prolonged inactivity; use Actions → Run workflow manually as needed.

## Safety and troubleshooting

- Never paste or commit a signing password or key. The setup passes secrets directly through standard input to GitHub CLI.
- Use a **new dedicated public repo**. The app's built-in updater expects exactly one prerelease in it. Do not add other prerelease APKs, rename the tag, or move ownership/repository name after installing the bootstrap APK.
- The automation is intentionally fail-closed: changed APK signing certificate, version downgrade, different DEX/resource structure, different source revision, ZIP alignment, or signature verification will stop publication. It does not blindly recolor every numeric constant.
- If setup is interrupted, confirm the repo contains only this kit and rerun with `--resume --repo <name>`. If publication is interrupted while assets are being replaced, review the Action logs before deleting conflicting assets or rerunning. The old app remains installed.
- If the Action fails on future upstream layout changes, stop and send the log to your patch maintainer. Do not weaken the checks.
- This kit isn't affiliated with CloudStream. See SOURCE_MODIFICATIONS.md for exact source/reproducibility information.

## Local build (advanced/testing)

The build script can also use your existing signing kit without GitHub Actions:

```powershell
py -m pip install -r requirements.txt
py scripts/patch_apk.py official.apk CloudStream-Orange-Updater.apk --repo bolkki/cloudstream-orange --signing-kit CloudStream_Orange_Signing_Kit.zip --metadata build-info.json
```

Only install a build with the real dedicated repo configured. A local build alone does not create or publish a release channel. Use Android SDK apksigner and zipalign for independent validation before distribution.
