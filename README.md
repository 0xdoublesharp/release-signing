# release-signing

Sign Mac and Android apps as part of a release, in GitHub Actions or on your own Mac. Every Mac app shares one Apple certificate, and each app adds a short settings file.

For a Mac app, it:

- signs every program and library inside, with the hardened runtime and the entitlements you choose
- puts the signed app back in your disk image, with the same window layout
- has Apple notarize it, attaches Apple's ticket, and checks that macOS will open it

For an Android app, it aligns the APK, signs it with the app's own key, and checks that people who already have the app can update.

Signing runs in its own job, so your dependencies and build scripts never see a signing key.

## Sign a Mac app

1. [Put the signing secrets in place](docs/setup.md).
2. Add `release-signing.json` to the app's repository:

   ```json
   {
     "macos": {
       "teamId": "ABCDE12345",
       "bundleId": "com.example.app",
       "entitlements": {
         ".": "packaging/app.plist"
       }
     }
   }
   ```

3. Add a job between your build and your release. Use a full commit hash in place of `COMMIT`. Keep other steps out of this job, because anything that runs in it could reach your key.

   ```yaml
   sign:
     needs: build
     runs-on: macos-26
     environment: signing
     permissions:
       contents: read
     steps:
       - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
       - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
         with:
           name: unsigned
           path: unsigned
       - uses: 0xdoublesharp/release-signing/macos@COMMIT
         with:
           app: unsigned/Example.dmg
           dmg: Example-1.2.0.dmg
         env:
           APPLE_SIGNING_CERTIFICATE_P12_BASE64: ${{ secrets.APPLE_SIGNING_CERTIFICATE_P12_BASE64 }}
           APPLE_SIGNING_CERTIFICATE_PASSWORD: ${{ secrets.APPLE_SIGNING_CERTIFICATE_PASSWORD }}
           APPLE_API_PRIVATE_KEY_BASE64: ${{ secrets.APPLE_API_PRIVATE_KEY_BASE64 }}
           APPLE_API_KEY_ID: ${{ secrets.APPLE_API_KEY_ID }}
           APPLE_API_ISSUER: ${{ secrets.APPLE_API_ISSUER }}
       - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
         with:
           name: signed
           path: signed/*
   ```

4. Test the signed app in a later job, then publish the files in `signed`. Make checksums and attestations from these files, because signing changes them.

`app` can be a `.app`, `.dmg`, `.zip`, or `.pkg`. Add `zip: Example-1.2.0.zip` to get a signed ZIP too.

To sign command-line tools, list their `.tar.gz` files in `cli`, one per line, and name each program in the settings:

```json
"cli": { "example": "com.example.cli" }
```

Apple's ticket can't be attached to a bare program, so a Mac needs an internet connection the first time it checks one.

## Sign an Android app

1. [Create the app's signing key](docs/setup.md#android).
2. Add the package name and the key's fingerprint to `release-signing.json`:

   ```json
   {
     "android": {
       "package": "com.example.app",
       "certificateSha256": "5F:2B:0C:…"
     }
   }
   ```

3. Build an unsigned release APK, then sign it in its own job:

   ```yaml
   - uses: 0xdoublesharp/release-signing/android@COMMIT
     with:
       apk: unsigned/app-release-unsigned.apk
       output: signed/Example-1.2.0.apk
     env:
       ANDROID_KEYSTORE_BASE64: ${{ secrets.ANDROID_KEYSTORE_BASE64 }}
       ANDROID_KEYSTORE_PASSWORD: ${{ secrets.ANDROID_KEYSTORE_PASSWORD }}
       ANDROID_KEY_ALIAS: ${{ secrets.ANDROID_KEY_ALIAS }}
   ```

## Settings

| Setting | Meaning |
| --- | --- |
| `macos.teamId` | Your Apple team. Certificates from other teams are refused. |
| `macos.bundleId` | The app's bundle identifier. |
| `macos.entitlements` | Entitlement files, by path inside the app. `.` is the app itself, and `*` matches any text, including `/`. Programs that match nothing get no entitlements. |
| `macos.identifiers` | Signing identifiers for code inside the app, by path. Without one, a file gets the bundle identifier followed by its own name. |
| `macos.cli` | The programs in your `.tar.gz` files, with a signing identifier for each. |
| `android.package` | The app's package name. |
| `android.certificateSha256` | The fingerprint of the app's signing key. |

A path that matches nothing stops the release, so a renamed helper can't lose its entitlements unnoticed. See an [example with every setting](docs/release-signing.example.json).

## Test the packaging without secrets

Set `trial: "true"` on the Mac action, or add `--trial` on your own Mac. This signs with a throwaway certificate and skips Apple. The app runs with the hardened runtime, so you can find missing entitlements before a release. A trial still loads libraries from other developers, which your real certificate [won't allow by default](docs/setup.md#add-an-app). Don't publish the result.

## Sign on your own Mac

You need Xcode or its command-line tools. The same secrets are read from the environment:

```sh
release-signing macos --app Example.dmg --dmg Example-1.2.0.dmg
```

If you keep them in [Locket](https://github.com/0xdoublesharp/locket), this asks for your approval and fills them in:

```sh
scripts/secrets.sh run apple macos --app Example.dmg --dmg Example-1.2.0.dmg
```

## When Apple takes too long

Most checks finish within 15 minutes, but the first ones for a new team can take days. Sign your first release on your own Mac, so no runner has to wait.

When the time in `timeout` runs out, the command exits with status 75 and keeps the signed files in `signed/unfinished`. Finish those files, because Apple's ticket doesn't fit a new signature:

```sh
release-signing macos-resume
```

In GitHub Actions, keep the files between attempts. Add one step before the signing step and one after it. Then **Re-run failed jobs** finishes the release.

```yaml
- uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
  if: github.run_attempt > 1
  continue-on-error: true
  with:
    name: unfinished
    path: signed/unfinished

# The signing step goes here.

- uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  if: failure() && hashFiles('signed/unfinished/state.json') != ''
  with:
    name: unfinished
    path: signed/unfinished
    overwrite: true
```

## More

- [Set up signing, add an app, or replace a key](docs/setup.md)
- [Read the secrets with Locket CI](docs/locket-ci.md)
