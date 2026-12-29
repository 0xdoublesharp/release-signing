#!/usr/bin/env bash
# Keep signing secrets in Locket and deliver them to a release.
set -euo pipefail

usage='Usage:
  scripts/secrets.sh save-apple CERTIFICATE.p12
      Save the Apple certificate in the apple profile and check that it works.
  scripts/secrets.sh new-android APP
      Create a signing key for an Android app in the android-APP profile.
  scripts/secrets.sh copy PROFILE OWNER/REPO [ENVIRONMENT]
      Copy a profile to GitHub Actions secrets. With ENVIRONMENT, only runs for
      v* tags can read them.
  scripts/secrets.sh run PROFILE COMMAND [OPTIONS]
      Run release-signing on this computer with the secrets in a profile.'

project=release-signing
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

names() {
  case "$1" in
    apple)
      echo APPLE_SIGNING_CERTIFICATE_P12_BASE64 APPLE_SIGNING_CERTIFICATE_PASSWORD
      echo APPLE_API_PRIVATE_KEY_BASE64 APPLE_API_KEY_ID APPLE_API_ISSUER
      ;;
    android-?*) echo ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_ALIAS ;;
    *) fail "The profile must be apple or android-APP, not $1." ;;
  esac
}

with_secrets() {
  local profile="$1" list name options=()
  shift
  list="$(names "$profile")"
  for name in $list; do options+=(--secret "$name"); done
  locket run --project "$project" --profile "$profile" "${options[@]}" -- "$@"
}

# Save a value from stdin, so it never appears in a command line. Without
# --upsert, Locket refuses to replace a value that is already there.
save() {
  local profile="$1" name="$2"
  shift 2
  locket set "$name" --project "$project" --profile "$profile" --source team-managed "$@"
}

create_project() {
  [[ -f "$root/locket.toml" ]] || (cd "$root" && locket init --name "$project" --profile apple --no-passkey)
}

save_apple() {
  [[ -f "$1" ]] || fail "$1 does not exist."
  create_project
  local name
  for name in APPLE_API_PRIVATE_KEY_BASE64 APPLE_API_KEY_ID APPLE_API_ISSUER; do
    (cd "$root" && locket link "$name" "$name")
  done
  base64 <"$1" | tr -d '\n' | save apple APPLE_SIGNING_CERTIFICATE_P12_BASE64 --upsert
  echo "Enter the password for $(basename "$1")."
  save apple APPLE_SIGNING_CERTIFICATE_PASSWORD --upsert
  with_secrets apple "$root/release-signing" macos-check
}

new_android() {
  local profile="android-$1" folder store saved
  create_project
  if saved="$(locket list --project "$project" --profile "$profile" --json 2>/dev/null)"; then
    [[ "$saved" != *ANDROID_KEYSTORE_BASE64* ]] ||
      fail "$1 already has a key, so keep using it. With a new key, $1 could not update on people's devices."
  else
    locket profile create "$profile" --project "$project"
  fi
  folder="$(mktemp -d)"
  # shellcheck disable=SC2064 # The folder is known now and gone from scope later.
  trap "rm -rf '$folder'" EXIT
  store="$folder/release.p12"
  ANDROID_KEYSTORE_PASSWORD="$(openssl rand -hex 24)"
  export ANDROID_KEYSTORE_PASSWORD
  keytool -genkeypair -keystore "$store" -storetype PKCS12 -storepass:env ANDROID_KEYSTORE_PASSWORD \
    -alias release-key -keyalg RSA -keysize 4096 -validity 10950 -dname "CN=$1" 2>/dev/null
  # Save the key last, so a key in Locket always has its password there too.
  printf '%s' "$ANDROID_KEYSTORE_PASSWORD" | save "$profile" ANDROID_KEYSTORE_PASSWORD --upsert
  # GitHub hides the alias in logs, so it shouldn't be a common word.
  printf 'release-key' | save "$profile" ANDROID_KEY_ALIAS --upsert
  base64 <"$store" | tr -d '\n' | save "$profile" ANDROID_KEYSTORE_BASE64
  echo "Add this to $1's release-signing.json as android.certificateSha256:"
  keytool -list -v -keystore "$store" -storepass:env ANDROID_KEYSTORE_PASSWORD | awk '/SHA256:/ {print $2; exit}'
  echo "Now save a second copy of the three values in your password manager. Nobody can replace a lost key."
}

copy() {
  local profile="$1" repository="$2" environment="${3:-}" policies list
  list="$(names "$profile")"
  if [[ -n "$environment" ]]; then
    policies="repos/$repository/environments/$environment/deployment-branch-policies"
    gh api --silent --method PUT "repos/$repository/environments/$environment" --input - \
      <<<'{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}'
    if [[ -z "$(gh api "$policies" --jq '.branch_policies[] | select(.name == "v*" and .type == "tag") | .id')" ]]; then
      gh api --silent --method POST "$policies" -f name='v*' -f type=tag
    fi
  fi
  # locket run uses strict mode and drops HOME, which gh needs for its config and keyring.
  local env_args=()
  [[ -z "${HOME:-}" ]] || env_args+=("HOME=$HOME")
  [[ -z "${XDG_CONFIG_HOME:-}" ]] || env_args+=("XDG_CONFIG_HOME=$XDG_CONFIG_HOME")
  [[ -z "${GH_CONFIG_DIR:-}" ]] || env_args+=("GH_CONFIG_DIR=$GH_CONFIG_DIR")
  # shellcheck disable=SC2086 # Secret names have no spaces.
  with_secrets "$profile" env ${env_args[@]+"${env_args[@]}"} "$root/scripts/secrets.sh" send-to-github "$repository" "$environment" $list
}

# "copy" runs this through Locket, which supplies the values.
send_to_github() {
  local repository="$1" environment="$2" name options=()
  shift 2
  [[ -z "$environment" ]] || options=(--env "$environment")
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || fail "$name is empty."
    printf '%s' "${!name}" | gh secret set "$name" --repo "$repository" ${options[@]+"${options[@]}"}
  done
}

command="${1:-}"
[[ $# -eq 0 ]] || shift
case "$command:$#" in
  save-apple:1) save_apple "$1" ;;
  new-android:1) new_android "$1" ;;
  copy:[23]) copy "$@" ;;
  run:0 | run:1) fail "$usage" ;;
  run:*)
    profile="$1"
    shift
    with_secrets "$profile" "$root/release-signing" "$@"
    ;;
  send-to-github:*) send_to_github "$@" ;;
  *) fail "$usage" ;;
esac
