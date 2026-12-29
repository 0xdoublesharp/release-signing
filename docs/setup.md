# Set up signing

## Apple

One certificate and one API key cover every Mac app from the same Apple team. The team needs an Apple Developer Program membership.

1. The team's Account Holder creates a **Developer ID Application** certificate in [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/certificates/list). Install it, then export it with its private key from Keychain Access as a `.p12` file with a strong password.
2. In [App Store Connect](https://appstoreconnect.apple.com/access/integrations/api), open **Users and Access**, choose **Integrations**, and add a team key with Developer access. Download its `.p8` file and keep it, because Apple only offers it once.
3. Save these five values:

   | Secret | Value |
   | --- | --- |
   | `APPLE_SIGNING_CERTIFICATE_P12_BASE64` | The `.p12` file, as base64 |
   | `APPLE_SIGNING_CERTIFICATE_PASSWORD` | The password of the `.p12` file |
   | `APPLE_API_PRIVATE_KEY_BASE64` | The `.p8` file, as base64 |
   | `APPLE_API_KEY_ID` | The key's ID |
   | `APPLE_API_ISSUER` | The issuer ID shown above the list of keys |

### With Locket

Store the three `APPLE_API` values in your Global Vault. Then run:

```sh
scripts/secrets.sh save-apple certificate.p12
```

This saves the certificate and its password, links the API key, and checks both with Apple. The first run also creates local `locket.toml` and `.env.example` files, which are gitignored here so your local Locket project ID isn't pushed to a public repository. After the check passes and you have a second copy in your password manager, delete the `.p12` and `.p8` files from your disk.

Copy the values to each app's repository:

```sh
scripts/secrets.sh copy apple OWNER/REPO signing
```

`signing` is a GitHub environment that only runs for `v*` tags can use. Private repositories on GitHub's Free plan can't keep secrets in an environment. For those, leave out `signing`, and the values become repository secrets that every workflow in the repository can read.

### Without Locket

Add the five values yourself, for example:

```sh
base64 < certificate.p12 | gh secret set APPLE_SIGNING_CERTIFICATE_P12_BASE64 --repo OWNER/REPO --env signing
```

Limit the environment to your release tags in the repository's settings.

## Android

Every Android app has its own key, and keeps it for life. An update signed with a different key doesn't install.

1. Create the key:

   ```sh
   scripts/secrets.sh new-android example
   ```

   This saves it in Locket and prints the fingerprint for the app's `release-signing.json`. Save a second copy in your password manager right away. Nobody can replace a lost key.

2. Copy it to the app's repository:

   ```sh
   scripts/secrets.sh copy android-example OWNER/REPO signing
   ```

3. Register your company in the [Android Developer Console](https://developer.android.com/developer-verification), then register the app's package name and key fingerprint. Google is making this a requirement for apps installed from outside the Play Store.

Without Locket, create the key with `keytool -genkeypair -storetype PKCS12` and add `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, and `ANDROID_KEY_ALIAS` as GitHub secrets. Use the same password for the keystore and the key.

## Add an app

1. Sign a build with a throwaway certificate, open the app, and try its main features:

   ```sh
   release-signing macos --app Example.dmg --dmg Example-signed.dmg --trial
   ```

2. Add the entitlements it needs to `release-signing.json`. The hardened runtime blocks these things until you allow them:

   | The app | Entitlement |
   | --- | --- |
   | Uses Electron | `com.apple.security.cs.allow-jit`, on the app and its helpers |
   | Uses the camera | `com.apple.security.device.camera` |
   | Records sound | `com.apple.security.device.audio-input` |
   | Uses the Mac's location | `com.apple.security.personal-information.location` |
   | Controls other apps with AppleScript | `com.apple.security.automation.apple-events` |
   | Loads plug-ins from other developers | `com.apple.security.cs.disable-library-validation` |

   Apple's [full list](https://developer.apple.com/documentation/security/hardened-runtime) also covers contacts, calendars, and photos.

   A trial can't show that the last one is missing. With your real certificate, an app only loads libraries signed by Apple or your team. Libraries that the app unpacks while it runs count too, so use PyInstaller's `--onedir` mode and keep native modules out of Electron's `app.asar`.

3. Copy the secrets to its repository.
4. Add the signing job from the [README](../README.md#sign-a-mac-app).
5. Sign the first release on your own Mac, and try the app before you publish it.

## Before a release

If your last release was a while ago, check your keys first:

```sh
scripts/secrets.sh run apple macos-check
```

This signs a small test file and connects to Apple with the API key. It checks the values in Locket, so if you replaced one since the last release, run `copy` for each app too.

Apple also refuses new releases while a developer agreement is missing or has expired. The team's Account Holder has to accept the new terms in their [developer account](https://developer.apple.com/account). Then re-run the signing job.

## Renew the Apple certificate

Releases show a warning during the certificate's last 60 days. Apps you already released keep working after it expires.

1. Create and export a new certificate.
2. Run `scripts/secrets.sh save-apple` with the new file.
3. Run `scripts/secrets.sh copy` for each app.

Let the old certificate expire. Macs stop opening apps signed with a revoked one.

## If a key leaks

**API key.** Revoke it in App Store Connect under **Users and Access**, **Integrations**. Released apps aren't affected. Create a new key, save its three values, and copy them to each app.

**Apple certificate.** Email product-security@apple.com to request its revocation. Every app signed with it then stops opening, so prepare new releases with a new certificate first.

**Android key.** Moving to a new key means that people have to reinstall the app.
