# Read the secrets with Locket CI

Each app's repository normally holds its own encrypted copy of the signing secrets. With [Locket CI](https://github.com/0xdoublesharp/locket/blob/main/docs/ci-cd.md), it holds an identity instead. Each release then opens an encrypted package that Locket publishes to your storage, so you can replace a secret, or withdraw a repository's access, in one place.

A package expires seven days after Locket last published it. Locket renews it while the `release-signing` project is unlocked on your Mac. If the project has been locked for a while, unlock it and run `locket team publish` before a release.

## Set it up

1. Save the API key in the `apple` profile. Locket CI doesn't deliver values that are linked from the Global Vault.

   ```sh
   for name in APPLE_API_PRIVATE_KEY_BASE64 APPLE_API_KEY_ID APPLE_API_ISSUER; do
     locket set "$name" --project release-signing --profile apple --source team-managed
   done
   ```

2. Follow [Locket's CI guide](https://github.com/0xdoublesharp/locket/blob/main/docs/ci-cd.md) to choose a storage bucket, create an identity for each app's repository, and publish. Give the identity read-only access to the profiles it needs.
3. Install Locket on the runner before the signing step, then replace the `APPLE_` values with a `locket` input:

   ```yaml
   - uses: 0xdoublesharp/release-signing/macos@COMMIT
     with:
       app: unsigned/Example.dmg
       dmg: Example-1.2.0.dmg
       locket: >-
         --owner ${{ vars.LOCKET_OWNER_FINGERPRINT }}
         --project ${{ vars.LOCKET_PROJECT_ID }}
         --profile apple
         --s3-bucket team-packages
         --s3-prefix release-signing
         --s3-endpoint ${{ vars.LOCKET_R2_ENDPOINT }}
         --s3-region auto
     env:
       LOCKET_CI_IDENTITY: ${{ secrets.LOCKET_CI_IDENTITY }}
       LOCKET_S3_ACCESS_KEY_ID: ${{ secrets.LOCKET_S3_ACCESS_KEY_ID }}
       LOCKET_S3_SECRET_ACCESS_KEY: ${{ secrets.LOCKET_S3_SECRET_ACCESS_KEY }}
   ```

The Android action takes the same `locket` input, with `--profile android-APP`.
