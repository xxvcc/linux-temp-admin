#!/bin/bash -p
# Online, keyless phase: verify a signed bundle, replace the still-draft assets,
# publish, then independently download and verify public versioned/Latest bytes.
[[ $- == *p* ]] || { echo "execute publish-release.sh directly; privileged Bash mode is required" >&2; exit 2; }
set -Eeuo pipefail
umask 077
ulimit -c 0 || { echo "cannot disable core dumps for the trusted publication phase" >&2; exit 1; }
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
while IFS= read -r inherited_name; do
  [[ "$inherited_name" == GIT_* ]] && unset "$inherited_name"
done < <(compgen -A variable)
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
unset SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS
unset GH_CONFIG_DIR XDG_CONFIG_HOME GIT_SSL_CAINFO GIT_SSL_CAPATH
unset TAR_OPTIONS GZIP BZIP2 BZIP XZ_OPT
GIT_NO_REPLACE_OBJECTS=1
GIT_NO_LAZY_FETCH=1
GIT_TERMINAL_PROMPT=0
GIT_CONFIG_NOSYSTEM=1
GIT_CONFIG_GLOBAL=/dev/null
GIT_CONFIG_SYSTEM=/dev/null
GIT_ASKPASS=/bin/false
SSH_ASKPASS=/bin/false
GIT_PAGER='cat'
GIT_OPTIONAL_LOCKS=0
OPENSSL_CONF=/dev/null
GH_HOST=github.com
GH_PROMPT_DISABLED=1
GH_PAGER='cat'
export PATH LC_ALL GIT_NO_REPLACE_OBJECTS GIT_NO_LAZY_FETCH GIT_TERMINAL_PROMPT \
  GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_ASKPASS SSH_ASKPASS \
  GIT_PAGER GIT_OPTIONAL_LOCKS OPENSSL_CONF GH_HOST GH_PROMPT_DISABLED GH_PAGER
unset OPENSSL_CONF_INCLUDE OPENSSL_MODULES OPENSSL_ENGINES
unset GPG_TTY GNUPGHOME
hash -r

MAX_BINARY_BYTES=67108864
MAX_METADATA_BYTES=1048576
MAX_RELEASE_VERSION_BYTES=128
LOCAL_COMMAND_TIMEOUT_SECONDS=120
SIGNER_TIMEOUT_SECONDS=300

SIGNED_DIR="${1:?usage: publish-release.sh /absolute/signed-dir /absolute/source/repo}"
SOURCE_DIR="${2:?usage: publish-release.sh /absolute/signed-dir /absolute/source/repo}"
REPO="xxvcc/linux-temp-admin"
: "${LTA_TRUSTED_SIGNER:?set LTA_TRUSTED_SIGNER to the fixed audited lta-release verifier}"
: "${LTA_TRUSTED_SIGNER_SHA256:?set its independently recorded SHA-256}"
: "${LTA_EXPECTED_SIGNED_BUNDLE_MANIFEST_SHA256:?set the independently recorded signed-bundle manifest SHA-256}"
: "${LTA_EXPECTED_TAG_SIGNER_FINGERPRINT:?set the independently recorded OpenPGP tag-signer fingerprint}"
: "${LTA_EXPECTED_RELEASE_SIGNER_PUBKEY:?set the independently recorded ed25519 public key used for this release}"

[[ -z "${LTA_SIGN_KEY:-}" ]] || { echo "LTA_SIGN_KEY must not be present on the online publishing machine" >&2; exit 1; }
[[ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]] \
  || { echo "set GH_TOKEN to a short-lived github.com release token" >&2; exit 1; }
GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
export GH_TOKEN
[[ "$SIGNED_DIR" == /* ]] || { echo "signed bundle must be a real absolute directory" >&2; exit 1; }
[[ "$SOURCE_DIR" == /* ]] || { echo "source repo must be an absolute directory" >&2; exit 1; }
[[ "$LTA_TRUSTED_SIGNER" == /* ]] \
  || { echo "trusted verifier must be an absolute regular non-symlink file" >&2; exit 1; }
[[ "$LTA_TRUSTED_SIGNER_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid trusted verifier SHA-256" >&2; exit 1; }
[[ "$LTA_EXPECTED_SIGNED_BUNDLE_MANIFEST_SHA256" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "invalid expected signed-bundle manifest SHA-256" >&2; exit 1; }
[[ "$LTA_EXPECTED_TAG_SIGNER_FINGERPRINT" =~ ^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$ ]] \
  || { echo "invalid expected OpenPGP tag-signer fingerprint" >&2; exit 1; }
[[ "$LTA_EXPECTED_RELEASE_SIGNER_PUBKEY" =~ ^[0-9A-Fa-f]{64}$ ]] \
  || { echo "invalid expected release-signer public key" >&2; exit 1; }
LTA_EXPECTED_TAG_SIGNER_FINGERPRINT="${LTA_EXPECTED_TAG_SIGNER_FINGERPRINT,,}"
LTA_EXPECTED_RELEASE_SIGNER_PUBKEY="${LTA_EXPECTED_RELEASE_SIGNER_PUBKEY,,}"

for command_name in awk cat chmod cmp cp curl diff dirname gh git grep mkdir mktemp readlink rm sha256sum sleep sort stat timeout wc; do
  command -v "$command_name" >/dev/null 2>&1 \
    || { echo "required command not found: $command_name" >&2; exit 1; }
done
curl -q --proto '=https' --proto-redir '=https' --connect-timeout 1 --max-time 1 --version >/dev/null 2>&1 \
  || { echo "curl does not support the required HTTPS and timeout options" >&2; exit 1; }
timeout -k 1 1 /bin/true \
	|| { echo "timeout does not support the required kill-after option" >&2; exit 1; }
sleep 0 || { echo "sleep command is not usable" >&2; exit 1; }
[[ -x /usr/bin/gpg ]] || { echo "required trusted command not found: /usr/bin/gpg" >&2; exit 1; }

# BEGIN GENERATED RELEASE SAFETY PRIMITIVES
local_with_timeout() {
  timeout -k 5 "$LOCAL_COMMAND_TIMEOUT_SECONDS" "$@"
}

require_trusted_tmp() {
  local tmp_meta tmp_uid tmp_mode
  [[ -d /tmp && ! -L /tmp ]] || { echo "/tmp must be a real directory" >&2; return 1; }
  tmp_meta="$(local_with_timeout stat -Lc '%u %a' -- /tmp)" \
    || { echo "cannot inspect /tmp" >&2; return 1; }
  read -r tmp_uid tmp_mode <<<"$tmp_meta"
  [[ "$tmp_uid" == 0 && "$tmp_mode" =~ ^[0-7]{4}$ ]] \
    || { echo "/tmp must be owned by root and have a valid sticky mode" >&2; return 1; }
  (( (8#$tmp_mode & 8#7000) == 8#1000 )) \
    || { echo "/tmp must have exactly the sticky special bit" >&2; return 1; }
}

require_safe_directory_path() {
  local path=$1 label=$2 allow_sticky_leaf=${3:-0} canonical meta type uid mode extra parent leaf=1
  canonical="$(local_with_timeout readlink -f -- "$path")" \
    || { echo "cannot resolve $label: $path" >&2; return 1; }
  [[ "$canonical" == "$path" ]] \
    || { echo "$label must be canonical and contain no symlinked ancestor: $path" >&2; return 1; }
  while :; do
    meta="$(local_with_timeout stat -c '%F|%u|%a' -- "$path")" \
      || { echo "cannot inspect $label ancestor: $path" >&2; return 1; }
    IFS='|' read -r type uid mode extra <<<"$meta"
    [[ "$meta" == "$type|$uid|$mode" && "$type" == directory && "$uid" =~ ^[0-9]+$ \
       && "$mode" =~ ^[0-7]{3,4}$ && -z "$extra" ]] \
      || { echo "$label ancestor has invalid metadata: $path" >&2; return 1; }
    if (( uid == 0 && (8#$mode & 8#7000) == 8#1000 )); then
      (( leaf == 0 || allow_sticky_leaf == 1 )) \
        || { echo "$label leaf must not be a shared sticky directory: $path" >&2; return 1; }
    elif (( (uid == 0 || uid == EUID) && (8#$mode & 8#7022) == 0 )); then
      :
    else
      echo "$label ancestor is owned or writable by an untrusted account: $path" >&2
      return 1
    fi
    [[ "$path" == / ]] && break
    parent="$(dirname -- "$path")"
    [[ "$parent" != "$path" ]] || { echo "cannot resolve $label ancestry" >&2; return 1; }
    path=$parent
    leaf=0
  done
}

require_regular_file_path() {
  local path=$1 label=$2 canonical type
  canonical="$(local_with_timeout readlink -f -- "$path")" \
    || { echo "cannot resolve $label: $path" >&2; return 1; }
  [[ "$canonical" == "$path" ]] \
    || { echo "$label must be canonical and contain no symlinked ancestor" >&2; return 1; }
  type="$(local_with_timeout stat -c '%F' -- "$path")" \
    || { echo "cannot inspect $label: $path" >&2; return 1; }
  [[ "$type" == "regular file" ]] \
    || { echo "$label must be a regular non-symlink file" >&2; return 1; }
}

require_safe_file_path() {
  local path=$1 label=$2 parent
  require_regular_file_path "$path" "$label"
  parent="$(dirname -- "$path")"
  require_safe_directory_path "$parent" "$label parent"
}

require_real_directory_path() {
  local path=$1 label=$2 canonical type
  canonical="$(local_with_timeout readlink -f -- "$path")" \
    || { echo "cannot resolve $label: $path" >&2; return 1; }
  [[ "$canonical" == "$path" ]] \
    || { echo "$label must be canonical and contain no symlinked ancestor" >&2; return 1; }
  type="$(local_with_timeout stat -c '%F' -- "$path")" \
    || { echo "cannot inspect $label: $path" >&2; return 1; }
  [[ "$type" == directory ]] || { echo "$label must be a real directory" >&2; return 1; }
}

require_safe_source_repo() {
  require_safe_directory_path "$SOURCE_DIR" "source repo"
  require_safe_directory_path "$SOURCE_DIR/.git" "source Git directory"
  local external_git_store
  for external_git_store in "$SOURCE_DIR/.git/commondir" \
    "$SOURCE_DIR/.git/objects/info/alternates" "$SOURCE_DIR/.git/objects/info/http-alternates"; do
    [[ ! -e "$external_git_store" && ! -L "$external_git_store" ]] \
      || { echo "source repo uses an external Git object or metadata store: $external_git_store" >&2; return 1; }
  done
}

file_limit_blocks() {
  local max=$1 unit
  # Bash uses 1024-byte `ulimit -f` blocks normally but 512-byte blocks in POSIX
  # or sh mode. Assuming 1024 halved the effective cap wherever the unit is 512,
  # rejecting files that are within the limit. Probe the inherited kernel value in
  # a command-substitution child, exactly as install.sh does, so the temporary
  # soft limit cannot escape into the caller.
  unit=$(
    ulimit -f 1 || exit 1
    awk '$1 == "Max" && $2 == "file" && $3 == "size" { print $4; found=1 }
         END { if (!found) exit 1 }' /proc/self/limits
  ) || { echo "could not determine the shell file-size limit unit" >&2; return 1; }
  case "$unit" in
    512 | 1024) ;;
    *) echo "unsupported shell file-size limit unit: $unit" >&2; return 1 ;;
  esac
  printf '%s\n' "$(( (max + unit - 1) / unit ))"
}

bounded_copy() {
  local source=$1 destination=$2 max=$3 blocks size
  blocks="$(file_limit_blocks "$max")" || return 1
  if ! ( ulimit -f "$blocks" || exit 1; local_with_timeout \
    cp --reflink=never --sparse=never -- "$source" "$destination" ); then
    echo "file exceeds its bounded-copy limit or could not be copied: $source" >&2
    return 1
  fi
  size="$(local_with_timeout stat -Lc '%s' -- "$destination")" \
    || { echo "copied file could not be measured: $destination" >&2; return 1; }
  (( size <= max )) \
    || { echo "file exceeds its bounded-copy limit: $source" >&2; return 1; }
}
# END GENERATED RELEASE SAFETY PRIMITIVES
require_trusted_tmp
require_real_directory_path "$SIGNED_DIR" "signed bundle"
require_safe_file_path "$LTA_TRUSTED_SIGNER" "trusted verifier"
require_safe_source_repo

gh_with_timeout() {
	timeout -k 5 300 gh "$@"
}
git_with_timeout() {
  timeout -k 5 "$LOCAL_COMMAND_TIMEOUT_SECONDS" git \
    -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.attributesFile=/dev/null \
    -c core.pager=cat -c pager.branch=false -c pager.tag=false "$@"
}

bundle_files=(COMMIT PREPARED_SHA256SUMS RELEASE_SIGNER_PUBKEY SHA256SUMS SIGNER_SHA256 TAG VERSION release_pubkey.hex \
  linux-temp-admin-linux-amd64 linux-temp-admin-linux-amd64.sig \
  linux-temp-admin-linux-arm64 linux-temp-admin-linux-arm64.sig)
for name in "${bundle_files[@]}" SIGNED_BUNDLE_SHA256SUMS; do
  require_regular_file_path "$SIGNED_DIR/$name" "signed-bundle file $name" \
    || { echo "missing regular signed-bundle file: $name" >&2; exit 1; }
done

# Snapshot the removable transfer once. Every subsequent check, upload, and
# comparison uses only this private directory, so a writer cannot swap a valid
# old bundle into the publication path after validation.
work="$(mktemp -d /tmp/lta-publish-release.XXXXXX)"
mkdir -m 0700 "$work/gh-config"
GH_CONFIG_DIR="$work/gh-config"
export GH_CONFIG_DIR
gpg_wrapper="$work/gpg-batch"
printf '%s\n' '#!/bin/sh' 'exec /usr/bin/gpg --batch --no-auto-key-retrieve "$@"' > "$gpg_wrapper"
chmod 0700 "$gpg_wrapper"
LATEST_PROMOTION_ATTEMPTED=0
PUBLISH_COMPLETE=0
recovery_dir=""
arm_latest_restoration() {
  # Commit a small, private recovery record before any possibly-applied Latest
  # mutation. Never retain gh configuration, API diagnostics, or the environment:
  # those may contain credentials. These identifiers and the independently pinned
  # bundle hash are enough to bind the manual recovery procedure to this run.
  if [[ -z "$recovery_dir" ]]; then
    recovery_dir="$(mktemp -d /tmp/lta-publish-recovery.XXXXXX)" || return 1
    chmod 0700 "$recovery_dir" || return 1
    {
      printf '%s\n' 'linux-temp-admin publication recovery v1'
      printf 'repo\t%s\ntag\t%s\nrelease-id\t%s\ncommit\t%s\n' \
        "$REPO" "$TAG" "$EXPECTED_RELEASE_ID" "$COMMIT"
      printf 'signed-bundle-manifest-sha256\t%s\n' "$LTA_EXPECTED_SIGNED_BUNDLE_MANIFEST_SHA256"
      printf 'baseline-highest-tag\t%s\nbaseline-highest-release-id\t%s\n' \
        "$BASELINE_HIGHEST_TAG" "$BASELINE_HIGHEST_ID"
    } > "$recovery_dir/context.tsv" || return 1
    chmod 0600 "$recovery_dir/context.tsv" || return 1
  fi
  LATEST_PROMOTION_ATTEMPTED=1
}
cleanup() {
  local status=$? preserve_recovery=0
  # Cleanup runs once. Repeated terminal/parent signals cannot interrupt its
  # bookkeeping or start a second restoration. Helpers retain their timeouts;
  # a process-group signal may still fail a helper, which preserves the record.
  trap '' HUP INT TERM
  trap - EXIT
  set +e
  if (( LATEST_PROMOTION_ATTEMPTED == 1 && PUBLISH_COMPLETE == 0 )); then
    (( status != 0 )) || status=1
    echo "stable publication failed after a mutation that could affect Latest; restoring the exact highest stable release other than $TAG" >&2
    if ! restore_latest_after_failed_promotion; then
      preserve_recovery=1
      echo "CRITICAL: automatic Latest restoration failed; keep the release unannounced and follow docs/releasing.md recovery" >&2
      if [[ -n "${recovery_dir:-}" ]]; then
        printf 'exit-status\t%s\n' "$status" >> "$recovery_dir/context.tsv" \
          || echo "warning: could not append the exit status to the recovery record" >&2
        echo "private recovery identifiers retained at: $recovery_dir/context.tsv" >&2
      else
        echo "CRITICAL: no recovery record is available; retain the independently recorded release identity and signed bundle" >&2
      fi
    fi
  fi
  timeout -k 5 "$LOCAL_COMMAND_TIMEOUT_SECONDS" rm -rf -- "$work" \
    || echo "warning: could not remove private publication workspace within timeout: $work" >&2
  if (( preserve_recovery == 0 )) && [[ -n "${recovery_dir:-}" ]]; then
    timeout -k 5 "$LOCAL_COMMAND_TIMEOUT_SECONDS" rm -rf -- "$recovery_dir" \
      || echo "warning: could not remove private recovery record within timeout: $recovery_dir" >&2
  fi
  exit "$status"
}
trap cleanup EXIT
# Bash's EXIT trap can see a preceding command's zero status when the shell is
# terminated directly. Convert each supported terminating signal explicitly;
# never infer signal failure from the EXIT trap's incoming status alone.
trap 'trap "" HUP INT TERM; exit 129' HUP
trap 'trap "" HUP INT TERM; exit 130' INT
trap 'trap "" HUP INT TERM; exit 143' TERM

# Pin the verifier by descriptor so the inode hashed here is the one every
# subsequent verify command executes.
exec {trusted_signer_fd}<"$LTA_TRUSTED_SIGNER"
trusted_signer="/proc/$$/fd/${trusted_signer_fd}"
[[ -f "$trusted_signer" && -x "$trusted_signer" ]] \
  || { echo "trusted verifier descriptor is not an executable regular file" >&2; exit 1; }
trusted_signer_metadata="$(local_with_timeout stat -Lc '%u %a' -- "$trusted_signer")"
read -r trusted_signer_uid trusted_signer_mode <<<"$trusted_signer_metadata"
[[ "$trusted_signer_uid" == 0 || "$trusted_signer_uid" == "$EUID" ]] \
  || { echo "trusted verifier is owned by an unexpected uid" >&2; exit 1; }
if [[ ! "$trusted_signer_mode" =~ ^[0-7]{3}$ ]] \
   || (( (8#$trusted_signer_mode & 8#022) != 0 )); then
  echo "trusted verifier has unsafe group/world-write or special mode bits" >&2
  exit 1
fi
trusted_signer_hash="$(timeout -k 5 "$LOCAL_COMMAND_TIMEOUT_SECONDS" sha256sum "$trusted_signer" | awk '{print $1}')"
[[ "$trusted_signer_hash" == "$LTA_TRUSTED_SIGNER_SHA256" ]] \
  || { echo "trusted verifier hash mismatch" >&2; exit 1; }
signer_with_timeout() {
  timeout -k 5 "$SIGNER_TIMEOUT_SECONDS" "$trusted_signer" "$@"
}
trusted_signer_protocol="$(signer_with_timeout version)"
[[ "$trusted_signer_protocol" == "lta-release-offline-v1" ]] \
  || { echo "unsupported trusted verifier protocol" >&2; exit 1; }

BUNDLE_DIR="$work/bundle"
mkdir -m 0700 "$BUNDLE_DIR"
for name in "${bundle_files[@]}" SIGNED_BUNDLE_SHA256SUMS; do
  limit=$MAX_METADATA_BYTES
  [[ "$name" != linux-temp-admin-linux-amd64 && "$name" != linux-temp-admin-linux-arm64 ]] \
    || limit=$MAX_BINARY_BYTES
  bounded_copy "$SIGNED_DIR/$name" "$BUNDLE_DIR/$name" "$limit"
done

[[ "$(sha256sum "$BUNDLE_DIR/SIGNED_BUNDLE_SHA256SUMS" | awk '{print $1}')" == "$LTA_EXPECTED_SIGNED_BUNDLE_MANIFEST_SHA256" ]] \
  || { echo "signed-bundle manifest differs from the independently recorded value" >&2; exit 1; }
[[ "$(awk 'NF {print $2}' "$BUNDLE_DIR/SIGNED_BUNDLE_SHA256SUMS")" == $'COMMIT\nPREPARED_SHA256SUMS\nRELEASE_SIGNER_PUBKEY\nSHA256SUMS\nSIGNER_SHA256\nTAG\nVERSION\nrelease_pubkey.hex\nlinux-temp-admin-linux-amd64\nlinux-temp-admin-linux-amd64.sig\nlinux-temp-admin-linux-arm64\nlinux-temp-admin-linux-arm64.sig' ]] \
  || { echo "signed bundle manifest has unexpected entries" >&2; exit 1; }
( cd "$BUNDLE_DIR" && sha256sum -c --strict SIGNED_BUNDLE_SHA256SUMS )
[[ "$(<"$BUNDLE_DIR/SIGNER_SHA256")" == "$LTA_TRUSTED_SIGNER_SHA256" ]] || { echo "bundle used another signer" >&2; exit 1; }
[[ "$(<"$BUNDLE_DIR/RELEASE_SIGNER_PUBKEY")" == "$LTA_EXPECTED_RELEASE_SIGNER_PUBKEY" ]] \
  || { echo "bundle was signed by a different release key" >&2; exit 1; }

TAG="$(<"$BUNDLE_DIR/TAG")"
VERSION="$(<"$BUNDLE_DIR/VERSION")"
COMMIT="$(<"$BUNDLE_DIR/COMMIT")"
[[ ${#TAG} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
   && ${#VERSION} -le $MAX_RELEASE_VERSION_BYTES \
   && "$TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z]+([.-][0-9A-Za-z]+)*))?$ \
   && "$VERSION" == "${TAG#v}" ]] \
  || { echo "invalid or inconsistent bundle tag/version" >&2; exit 1; }
major="${BASH_REMATCH[1]}"
(( ${#major} > 1 || 10#$major >= 2 )) || { echo "release tags below v2 are not supported" >&2; exit 1; }
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid bundle commit" >&2; exit 1; }
[[ "$(awk 'NF {print $2}' "$BUNDLE_DIR/SHA256SUMS")" == $'linux-temp-admin-linux-amd64\nlinux-temp-admin-linux-amd64.sig\nlinux-temp-admin-linux-arm64\nlinux-temp-admin-linux-arm64.sig' ]] \
  || { echo "release SHA256SUMS has unexpected entries" >&2; exit 1; }
( cd "$BUNDLE_DIR" && sha256sum -c --strict SHA256SUMS )
[[ "$(wc -l < "$BUNDLE_DIR/RELEASE_SIGNER_PUBKEY")" -eq 1 ]] \
  || { echo "release-signer key file must contain exactly one line" >&2; exit 1; }
grep -Fqx "$LTA_EXPECTED_RELEASE_SIGNER_PUBKEY" "$BUNDLE_DIR/RELEASE_SIGNER_PUBKEY" \
  || { echo "release-signer key file is malformed" >&2; exit 1; }
awk '/^[[:space:]]*(#|$)/ {next} {gsub(/[[:space:]]/, ""); print tolower($0)}' "$BUNDLE_DIR/release_pubkey.hex" \
  | grep -Fqx "$LTA_EXPECTED_RELEASE_SIGNER_PUBKEY" \
  || { echo "selected release signer is absent from the tagged keyring" >&2; exit 1; }
awk '
  /^[[:space:]]*(#|$)/ { next }
  { gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if (length($0) != 64 || $0 !~ /^[0-9A-Fa-f]+$/ || seen[tolower($0)]++) exit 1; count++ }
  END { if (!count) exit 1 }
' "$BUNDLE_DIR/release_pubkey.hex" || { echo "signed-bundle release keyring is malformed or duplicated" >&2; exit 1; }
for arch in amd64 arm64; do
  asset="$BUNDLE_DIR/linux-temp-admin-linux-${arch}"
  [[ -s "$asset" && "$(wc -c < "$asset")" -le "$MAX_BINARY_BYTES" ]] \
    || { echo "signed ${arch} binary is empty or exceeds the 64 MiB client limit" >&2; exit 1; }
  [[ "$(wc -c < "$BUNDLE_DIR/linux-temp-admin-linux-${arch}.sig")" -eq 64 ]] || { echo "invalid ${arch} signature size" >&2; exit 1; }
  signer_with_timeout verify "$BUNDLE_DIR/RELEASE_SIGNER_PUBKEY" \
    "$BUNDLE_DIR/linux-temp-admin-linux-${arch}" "$BUNDLE_DIR/linux-temp-admin-linux-${arch}.sig"
done

if ! tag_object="$(git_with_timeout -C "$SOURCE_DIR" rev-parse --verify "refs/tags/${TAG}^{tag}")"; then
  echo "$TAG must resolve to an annotated tag object" >&2
  exit 1
fi
tag_commit="$(git_with_timeout -C "$SOURCE_DIR" rev-parse --verify "${tag_object}^{commit}")"
[[ "$tag_commit" == "$COMMIT" ]] || { echo "bundle commit differs from local tag" >&2; exit 1; }
git_with_timeout -C "$SOURCE_DIR" ls-tree -r -z "$tag_commit" > "$work/tag-tree"
while IFS= read -r -d '' tree_entry; do
  tree_mode=${tree_entry%% *}
  [[ "$tree_mode" != 120000 && "$tree_mode" != 160000 ]] \
    || { echo "$TAG contains a symlink or submodule; release source must be self-contained" >&2; exit 1; }
done < "$work/tag-tree"
embedded_tag="$(git_with_timeout -C "$SOURCE_DIR" cat-file tag "$tag_object" | awk '
  /^$/ { headers=0 }
  headers != 0 && /^tag / { if (found++) exit 2; sub(/^tag /, ""); value=$0 }
  NR == 1 { headers=1 }
  END { if (found != 1) exit 1; print value }
')"
[[ "$embedded_tag" == "$TAG" ]] \
  || { echo "annotated tag object names $embedded_tag, not $TAG" >&2; exit 1; }
if ! tag_status="$(git_with_timeout -c gpg.format=openpgp -c gpg.program="$gpg_wrapper" \
  -c gpg.openpgp.program="$gpg_wrapper" \
  -C "$SOURCE_DIR" verify-tag --raw "$tag_object" 2>&1)"; then
  printf '%s\n' "$tag_status" >&2
  echo "$TAG does not have a valid OpenPGP signature" >&2
  exit 1
fi
printf '%s\n' "$tag_status" | awk -v expected="$LTA_EXPECTED_TAG_SIGNER_FINGERPRINT" '
  $1 == "[GNUPG:]" && $2 == "VALIDSIG" && (tolower($3) == expected || tolower($NF) == expected) { matched++ }
  END { exit(matched == 1 ? 0 : 1) }
' || { echo "$TAG was not signed by the independently pinned OpenPGP key" >&2; exit 1; }
remote_tag="$(gh_with_timeout api "repos/${REPO}/git/ref/tags/${TAG}" --jq '.object.sha')"
[[ "$tag_object" == "$remote_tag" ]] || { echo "local and GitHub tag objects differ" >&2; exit 1; }
ancestry="$(gh_with_timeout api "repos/${REPO}/compare/${tag_commit}...main" --jq '.status')"
[[ "$ancestry" == identical || "$ancestry" == ahead ]] \
  || { echo "$TAG is not contained in GitHub main" >&2; exit 1; }
successful_sha="$(gh_with_timeout run list --repo "$REPO" --workflow release.yml --branch "$TAG" --event push --limit 100 \
  --json conclusion,headSha,headBranch \
  --jq "first(.[] | select(.conclusion == \"success\" and .headSha == \"$tag_commit\" and .headBranch == \"$TAG\")) | .headSha // \"\"")"
[[ "$successful_sha" == "$tag_commit" ]] || { echo "no successful Release workflow for $TAG at $tag_commit" >&2; exit 1; }
git_with_timeout -C "$SOURCE_DIR" show "$tag_commit:internal/selfmanage/release_pubkey.hex" > "$work/tag-keyring.hex"
cmp "$work/tag-keyring.hex" "$BUNDLE_DIR/release_pubkey.hex" || { echo "bundle keyring differs from tagged source" >&2; exit 1; }

decimal_gt() {
  local left=$1 right=$2
  (( ${#left} > ${#right} )) && return 0
  (( ${#left} < ${#right} )) && return 1
  [[ "$left" > "$right" ]]
}

stable_tag_gt() {
  local newer=$1 older=$2 nmajor nminor npatch omajor ominor opatch pair left right
  [[ ${#newer} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
     && "$newer" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || return 1
  nmajor=${BASH_REMATCH[1]}; nminor=${BASH_REMATCH[2]}; npatch=${BASH_REMATCH[3]}
  [[ ${#older} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
     && "$older" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || return 1
  omajor=${BASH_REMATCH[1]}; ominor=${BASH_REMATCH[2]}; opatch=${BASH_REMATCH[3]}
  for pair in "$nmajor:$omajor" "$nminor:$ominor" "$npatch:$opatch"; do
    left=${pair%%:*}; right=${pair#*:}
    decimal_gt "$left" "$right" && return 0
    decimal_gt "$right" "$left" && return 1
  done
  return 1
}

highest_stable_release_excluding() {
  local excluded=${1:-} release_tags tag highest=""
  release_tags="$(gh_with_timeout api --paginate "repos/${REPO}/releases?per_page=100" \
    --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name')" || return 1
  while IFS= read -r tag; do
    [[ -n "$tag" ]] || continue
    [[ ${#tag} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
       && "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
      || { echo "published stable release has a non-canonical tag: $tag" >&2; return 1; }
    [[ -z "$excluded" || "$tag" != "$excluded" ]] || continue
    if [[ -z "$highest" ]] || stable_tag_gt "$tag" "$highest"; then
      highest=$tag
    fi
  done <<<"$release_tags"
  printf '%s\n' "$highest"
}

current_latest_tag() {
  local latest response_file api_status status_count not_found_count
  response_file="$work/latest-api-response"
  if latest="$(gh_with_timeout release view --repo "$REPO" --json tagName --jq '.tagName' 2>"$work/latest-view-error")"; then
    [[ ${#latest} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
       && "$latest" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
      || { echo "Latest has a non-canonical stable tag: $latest" >&2; return 1; }
    printf '%s\n' "$latest"
    return 0
  fi

  # gh release view exits nonzero when the repository has no Latest release.
  # Confirm the exact REST 404 so authentication, transport, and API failures
  # can never be mistaken for the valid empty-Latest state.
  if gh_with_timeout api --include "repos/${REPO}/releases/latest" >"$response_file" 2>&1; then
    api_status=0
  else
    api_status=$?
  fi
  if [[ "$api_status" -eq 0 ]]; then
    echo "Latest lookup was inconsistent: release view failed but the REST route succeeded" >&2
    return 1
  fi
  if [[ "$api_status" -ne 1 ]]; then
    cat "$work/latest-view-error" "$response_file" >&2
    echo "Latest REST lookup failed with unexpected status $api_status" >&2
    return 1
  fi
  status_count="$(grep -Ec '^HTTP/[0-9.]+ [0-9]{3}([[:space:]]|$)' "$response_file" || true)"
  not_found_count="$(grep -Ec '^HTTP/[0-9.]+ 404([[:space:]]|$)' "$response_file" || true)"
  if [[ "$status_count" -eq 1 && "$not_found_count" -eq 1 ]]; then
    printf '\n'
    return 0
  fi
  cat "$work/latest-view-error" "$response_file" >&2
  echo "could not determine the exact Latest release" >&2
  return 1
}

current_latest_release() {
  local latest state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  latest="$(current_latest_tag)" || return 1
  if [[ -z "$latest" ]]; then
    printf '\n'
    return 0
  fi
  state="$(gh_with_timeout api "repos/${REPO}/releases/latest" \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)')" \
    || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$latest" \
    && ${#actual_tag} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
    && "$actual_tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ \
    && "$actual_draft" == false && "$actual_prerelease" == false \
    && "$actual_immutable" == true && "$actual_id" =~ ^[1-9][0-9]*$ ]] \
    || { echo "Latest is not one immutable published stable Release: $state" >&2; return 1; }
  printf '%s %s\n' "$actual_tag" "$actual_id"
}

require_latest_release_exact() {
  local expected_tag=$1 expected_id=$2 context=$3 state actual_tag="" actual_id="" extra
  if [[ -n "$expected_tag" ]]; then
    [[ ${#expected_tag} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
      && "$expected_tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ \
      && "$expected_id" =~ ^[1-9][0-9]*$ ]] \
      || { echo "$context: invalid expected Latest identity" >&2; return 1; }
  else
    [[ -z "$expected_id" ]] \
      || { echo "$context: an empty Latest tag cannot have a Release identity" >&2; return 1; }
  fi
  state="$(current_latest_release)" || return 1
  if [[ -n "$state" ]]; then
    read -r actual_tag actual_id extra <<<"$state"
    [[ -z "$extra" && "$state" == "$actual_tag $actual_id" ]] \
      || { echo "$context: malformed Latest identity: $state" >&2; return 1; }
  fi
  [[ "$actual_tag" == "$expected_tag" && "$actual_id" == "$expected_id" ]] \
    || { echo "$context: Latest is ${actual_tag:-<none>} (${actual_id:-no-id}), expected exactly ${expected_tag:-<none>} (${expected_id:-no-id})" >&2; return 1; }
}

restore_latest_after_failed_promotion() {
  local expected expected_id="" current current_tag current_id extra confirmed_highest
  expected="$(highest_stable_release_excluding "$TAG")" \
    || { echo "could not enumerate the stable release to restore" >&2; return 1; }
  if [[ -n "$expected" ]]; then
    expected_id="$(resolve_published_stable_release_id "$expected")" \
      || { echo "could not bind $expected to a numeric GitHub Release identity" >&2; return 1; }
    set_latest_by_release_id "$expected_id" "$expected" true \
      || { echo "could not restore $expected as Latest" >&2; return 1; }
  else
    current="$(current_latest_release)" \
      || { echo "could not determine whether Latest needs to be cleared" >&2; return 1; }
    if [[ -n "$current" ]]; then
      read -r current_tag current_id extra <<<"$current"
      [[ -z "$extra" && "$current" == "$current_tag $current_id" \
        && "$current_tag" == "$TAG" && "$current_id" == "$EXPECTED_RELEASE_ID" ]] \
        || { echo "Latest unexpectedly points to $current while no stable fallback was enumerated" >&2; return 1; }
      set_latest_by_release_id "$EXPECTED_RELEASE_ID" "$TAG" false \
        || { echo "could not clear Latest when no other stable release exists" >&2; return 1; }
    fi
  fi
  require_latest_release_exact "$expected" "$expected_id" "Latest restoration failed" || return 1
  confirmed_highest="$(highest_stable_release_excluding "$TAG")" \
    || { echo "could not re-enumerate stable releases after Latest restoration" >&2; return 1; }
  [[ "$confirmed_highest" == "$expected" ]] \
    || { echo "the highest stable release changed during Latest restoration: now ${confirmed_highest:-<none>}, restored ${expected:-<none>}" >&2; return 1; }
  echo "restored Latest to ${expected:-<none>}" >&2
}

initial_release_state() {
  local records actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  local match_count=0 match_state=""
  # The tag-specific REST endpoint exposes published releases only. The
  # authenticated list endpoint also exposes drafts to this write-capable token,
  # and lets us reject an ambiguous duplicate tag before binding its numeric ID.
  records="$(gh_with_timeout api --paginate "repos/${REPO}/releases?per_page=100" \
    --jq '.[] | [.tag_name, (.draft|tostring), (.prerelease|tostring), (.immutable|tostring), (.id|tostring)] | @tsv')" \
    || return 1
  if [[ -n "$records" ]]; then
    while IFS=$'\t' read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra; do
      [[ -n "$actual_tag" ]] || continue
      [[ -z "$extra" && "$actual_id" =~ ^[1-9][0-9]*$ \
        && ( "$actual_draft" == true || "$actual_draft" == false ) \
        && ( "$actual_prerelease" == true || "$actual_prerelease" == false ) \
        && ( "$actual_immutable" == true || "$actual_immutable" == false ) ]] \
        || { echo "GitHub returned a malformed Release while binding tag $TAG" >&2; return 1; }
      [[ "$actual_tag" == "$TAG" ]] || continue
      match_count=$((match_count + 1))
      match_state="$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id"
    done <<<"$records"
  fi
  (( match_count == 1 )) \
    || { echo "tag $TAG does not resolve to exactly one visible GitHub Release" >&2; return 1; }
  printf '%s\n' "$match_state"
}

bound_release_state() {
  [[ "${EXPECTED_RELEASE_ID:-}" =~ ^[1-9][0-9]*$ ]] \
    || { echo "initial GitHub Release identity was not bound" >&2; return 1; }
  gh_with_timeout api "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}" \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)'
}

bind_initial_release() {
  local state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  state="$(initial_release_state)" || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_id" =~ ^[1-9][0-9]*$ ]] \
    || { echo "GitHub Release has no valid numeric identity: $state" >&2; return 1; }
  case "$actual_tag $actual_draft $actual_prerelease $actual_immutable" in
    "$TAG true false false"|"$TAG true true false") RELEASE_WAS_DRAFT=1 ;;
    "$TAG false $expected_prerelease true") RELEASE_WAS_DRAFT=0 ;;
    *)
      echo "release is neither the expected mutable draft nor the expected immutable published release: $state" >&2
      return 1
      ;;
  esac
  EXPECTED_RELEASE_ID=$actual_id
}

require_immutable_release() {
  local state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  state="$(bound_release_state)" || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$TAG" && "$actual_draft" == false \
    && "$actual_prerelease" == "$expected_prerelease" && "$actual_immutable" == true \
    && "$actual_id" =~ ^[1-9][0-9]*$ ]] \
    || { echo "published release is not the expected immutable GitHub Release: $state" >&2; return 1; }
  if [[ "$actual_id" != "$EXPECTED_RELEASE_ID" ]]; then
    echo "immutable GitHub Release identity changed: $actual_id, expected $EXPECTED_RELEASE_ID" >&2
    return 1
  fi
}

require_draft() {
  local state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  state="$(bound_release_state)" || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_draft" == true && "$actual_immutable" == false \
    && "$actual_tag" == "$TAG" && "$actual_id" =~ ^[1-9][0-9]*$ \
    && ( "$actual_prerelease" == true || "$actual_prerelease" == false ) ]] \
    || { echo "release is no longer the expected mutable draft: $state" >&2; return 1; }
  [[ "$actual_id" == "$EXPECTED_RELEASE_ID" ]] \
    || { echo "draft GitHub Release identity changed: $actual_id, expected $EXPECTED_RELEASE_ID" >&2; return 1; }
}

publish_bound_release() {
  local state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  state="$(gh_with_timeout api --method PATCH "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}" \
    -f "tag_name=${TAG}" \
    -F draft=false -F "prerelease=${expected_prerelease}" -f make_latest=false \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)')" \
    || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$TAG" && "$actual_draft" == false \
    && "$actual_prerelease" == "$expected_prerelease" \
    && ( "$actual_immutable" == true || "$actual_immutable" == false ) \
    && "$actual_id" == "$EXPECTED_RELEASE_ID" ]] \
    || { echo "GitHub returned an unexpected state after publishing bound Release $EXPECTED_RELEASE_ID: $state" >&2; return 1; }
}

secure_failed_publication_state() {
  local state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra rollback_state
  state="$(bound_release_state)" \
    || { echo "cannot confirm whether bound Release $EXPECTED_RELEASE_ID became public" >&2; return 1; }
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$TAG" && "$actual_id" == "$EXPECTED_RELEASE_ID" \
    && ( "$actual_draft" == true || "$actual_draft" == false ) \
    && ( "$actual_prerelease" == true || "$actual_prerelease" == false ) \
    && ( "$actual_immutable" == true || "$actual_immutable" == false ) ]] \
    || { echo "cannot safely classify bound Release after publication failure: $state" >&2; return 1; }

  if [[ "$actual_draft" == true && "$actual_immutable" == false ]]; then
    echo "bound Release $EXPECTED_RELEASE_ID remained a mutable draft" >&2
    return 0
  fi
  if [[ "$actual_draft" == false && "$actual_immutable" == true \
        && "$actual_prerelease" == "$expected_prerelease" ]]; then
    echo "bound Release $EXPECTED_RELEASE_ID is already immutable; leaving it unannounced" >&2
    return 0
  fi
  if [[ "$actual_draft" != false || "$actual_immutable" != false ]]; then
    echo "bound Release has an unsafe state that cannot be rolled back automatically: $state" >&2
    return 1
  fi

  rollback_state="$(gh_with_timeout api --method PATCH "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}" \
    -f "tag_name=${TAG}" \
    -F draft=true -F "prerelease=${expected_prerelease}" -f make_latest=false \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)')" \
    || { echo "could not return mutable Release $EXPECTED_RELEASE_ID to draft" >&2; return 1; }
  [[ "$rollback_state" == "$TAG true $expected_prerelease false $EXPECTED_RELEASE_ID" ]] \
    || { echo "GitHub returned an unexpected state after mutable-release rollback: $rollback_state" >&2; return 1; }
  require_draft || return 1
  echo "returned mutable Release $EXPECTED_RELEASE_ID to draft after publication failure" >&2
}

resolve_published_stable_release_id() {
  local tag=$1 state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  [[ ${#tag} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
     && "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
    || { echo "cannot resolve non-canonical stable tag: $tag" >&2; return 1; }
  state="$(gh_with_timeout api "repos/${REPO}/releases/tags/${tag}" \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)')" \
    || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$tag" && "$actual_draft" == false && "$actual_prerelease" == false \
    && "$actual_immutable" == true \
    && "$actual_id" =~ ^[1-9][0-9]*$ ]] \
    || { echo "stable tag $tag does not resolve to one published GitHub Release: $state" >&2; return 1; }
  printf '%s\n' "$actual_id"
}

set_latest_by_release_id() {
  local release_id=$1 tag=$2 make_latest=$3 state actual_tag actual_draft actual_prerelease actual_immutable actual_id extra
  [[ "$release_id" =~ ^[1-9][0-9]*$ \
    && ${#tag} -le $((MAX_RELEASE_VERSION_BYTES + 1)) \
    && "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ \
    && ( "$make_latest" == true || "$make_latest" == false ) ]] \
    || { echo "invalid bound Release identity for Latest update" >&2; return 1; }
  state="$(gh_with_timeout api --method PATCH "repos/${REPO}/releases/${release_id}" \
    -f "tag_name=${tag}" \
    -f "make_latest=${make_latest}" \
    --jq '. | (.tag_name|tostring) + " " + (.draft|tostring) + " " + (.prerelease|tostring) + " " + (.immutable|tostring) + " " + (.id|tostring)')" \
    || return 1
  read -r actual_tag actual_draft actual_prerelease actual_immutable actual_id extra <<<"$state"
  [[ -z "$extra" && "$state" == "$actual_tag $actual_draft $actual_prerelease $actual_immutable $actual_id" \
    && "$actual_tag" == "$tag" && "$actual_draft" == false && "$actual_prerelease" == false \
    && "$actual_immutable" == true \
    && "$actual_id" == "$release_id" ]] \
    || { echo "GitHub returned an unexpected state after Latest update: $state" >&2; return 1; }
}
require_remote_tag_object() {
  [[ "$(gh_with_timeout api "repos/${REPO}/git/ref/tags/${TAG}" --jq '.object.sha')" == "$tag_object" ]] \
    || { echo "GitHub tag object changed during publication" >&2; exit 1; }
}
remote_asset_names() {
  gh_with_timeout api --paginate "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets?per_page=100" \
    --jq '.[].name' | LC_ALL=C sort
}
require_recoverable_draft_assets() {
  local got
  got="$(remote_asset_names)" || return 1
  printf '%s\n' "$got" | awk '
    $0 == "SHA256SUMS" || $0 == "linux-temp-admin-linux-amd64" ||
      $0 == "linux-temp-admin-linux-amd64.sig" || $0 == "linux-temp-admin-linux-arm64" ||
      $0 == "linux-temp-admin-linux-arm64.sig" {
        if (seen[$0]++) invalid=1
        next
    }
    { invalid=1 }
    END {
      core=seen["SHA256SUMS"] + seen["linux-temp-admin-linux-amd64"]
      core += seen["linux-temp-admin-linux-arm64"]
      signatures=seen["linux-temp-admin-linux-amd64.sig"]
      signatures += seen["linux-temp-admin-linux-arm64.sig"]
      total=core + signatures
      staged=(total == 3 && core == 3)
      interrupted=(total == 4 || total == 5)
      if (invalid || (!staged && !interrupted)) exit 1
    }
  ' || {
    echo "draft assets are neither the staged set nor a recoverable one-asset interruption" >&2
    printf '%s\n' "$got" >&2
    return 1
  }
}
require_exact_signed_assets() {
  local got expected
  got="$(remote_asset_names)" || return 1
  expected=$'SHA256SUMS\nlinux-temp-admin-linux-amd64\nlinux-temp-admin-linux-amd64.sig\nlinux-temp-admin-linux-arm64\nlinux-temp-admin-linux-arm64.sig'
  [[ "$got" == "$expected" ]] \
    || { echo "release does not contain exactly the signed release assets" >&2; printf '%s\n' "$got" >&2; return 1; }
}
require_remote_asset_digests() {
  local got expected name digest size
  got="$(gh_with_timeout api --paginate "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets?per_page=100" \
    --jq '.[] | [.name, (.digest // ""), (.size|tostring)] | @tsv' | LC_ALL=C sort)"
  expected="$({
    for name in SHA256SUMS linux-temp-admin-linux-amd64 linux-temp-admin-linux-amd64.sig \
      linux-temp-admin-linux-arm64 linux-temp-admin-linux-arm64.sig; do
      digest="$(sha256sum "$BUNDLE_DIR/$name" | awk '{print $1}')"
      size="$(wc -c < "$BUNDLE_DIR/$name")"
      printf '%s\tsha256:%s\t%s\n' "$name" "$digest" "$size"
    done
  } | LC_ALL=C sort)"
  [[ "$got" == "$expected" ]] \
    || { echo "remote release asset digests differ from the signed bundle" >&2; diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$got") >&2 || true; exit 1; }
}
download_draft_asset() {
  local name=$1 max=$2 out=$3 record advertised_size api_url blocks actual_size
  record="$(gh_with_timeout api --paginate "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets?per_page=100" \
    --jq ".[] | select(.name == \"$name\") | [(.size|tostring), .url] | @tsv")"
  IFS=$'\t' read -r advertised_size api_url <<<"$record"
  [[ "$advertised_size" =~ ^[0-9]+$ && "$advertised_size" -gt 0 && "$advertised_size" -le "$max" ]] \
    || { echo "invalid or oversized advertised draft asset: $name" >&2; return 1; }
  [[ "$api_url" == "https://api.github.com/repos/${REPO}/releases/assets/"* ]] \
    || { echo "unexpected GitHub asset API URL for $name" >&2; return 1; }
  blocks="$(file_limit_blocks "$max")" || return 1
  ( ulimit -f "$blocks" || exit 1; gh_with_timeout api -H 'Accept: application/octet-stream' "$api_url" > "$out" ) \
    || { echo "bounded draft download failed: $name" >&2; return 1; }
  actual_size="$(wc -c < "$out")"
  [[ "$actual_size" -eq "$advertised_size" && "$actual_size" -le "$max" ]] \
    || { echo "draft asset size changed during download: $name" >&2; return 1; }
}

replace_bound_draft_assets() {
  local records name asset_id api_url extra upload_template upload_endpoint result
  local actual_id actual_name actual_size actual_url expected_size record_count=0 core_count=0
  local -A seen_names=() seen_ids=()
  records="$(gh_with_timeout api --paginate "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets?per_page=100" \
    --jq '.[] | [.name, (.id|tostring), .url] | @tsv' | LC_ALL=C sort)" || return 1
  if [[ -n "$records" ]]; then
    while IFS=$'\t' read -r name asset_id api_url extra; do
      case "$name" in
        SHA256SUMS|linux-temp-admin-linux-amd64|linux-temp-admin-linux-arm64)
          core_count=$((core_count + 1))
          ;;
        linux-temp-admin-linux-amd64.sig|linux-temp-admin-linux-arm64.sig) ;;
        *) echo "bound draft contains an unexpected asset: $name" >&2; return 1 ;;
      esac
      [[ -z "$extra" && "$asset_id" =~ ^[1-9][0-9]*$ \
        && "$api_url" == "https://api.github.com/repos/${REPO}/releases/assets/${asset_id}" ]] \
        || { echo "bound draft asset has invalid identity: $name $asset_id $api_url" >&2; return 1; }
      [[ -z "${seen_names[$name]+present}" && -z "${seen_ids[$asset_id]+present}" ]] \
        || { echo "bound draft repeats an asset name or identity: $name $asset_id" >&2; return 1; }
      seen_names[$name]=1
      seen_ids[$asset_id]=1
      record_count=$((record_count + 1))
    done <<<"$records"
  fi
  (( (record_count == 3 && core_count == 3) || record_count == 4 || record_count == 5 )) \
    || { echo "bound draft is neither the staged set nor a recoverable one-asset interruption" >&2; return 1; }

  upload_template="$(gh_with_timeout api "repos/${REPO}/releases/${EXPECTED_RELEASE_ID}" --jq '.upload_url')" \
    || return 1
  [[ "$upload_template" == "https://uploads.github.com/repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets{?name,label}" ]] \
    || { echo "bound Release returned an unexpected upload URL: $upload_template" >&2; return 1; }
  upload_endpoint="https://uploads.github.com/repos/${REPO}/releases/${EXPECTED_RELEASE_ID}/assets"

  # Fill every absent asset first. Once the set is complete, each old asset is
  # deleted immediately before its replacement, so an interrupted run can leave
  # at most one of the five final assets absent and is safe to resume.
  for name in linux-temp-admin-linux-amd64 linux-temp-admin-linux-amd64.sig \
    linux-temp-admin-linux-arm64 linux-temp-admin-linux-arm64.sig SHA256SUMS; do
    [[ -z "${seen_names[$name]+present}" ]] || continue
    require_draft || return 1
    expected_size="$(wc -c < "$BUNDLE_DIR/$name")"
    result="$(gh_with_timeout api --method POST -H 'Content-Type: application/octet-stream' \
      "${upload_endpoint}?name=${name}" --input "$BUNDLE_DIR/$name" \
      --jq '[.id, .name, (.size|tostring), .url] | @tsv')" \
      || { echo "could not upload bound draft asset: $name" >&2; return 1; }
    IFS=$'\t' read -r actual_id actual_name actual_size actual_url extra <<<"$result"
    [[ -z "$extra" && "$result" == "$actual_id"$'\t'"$actual_name"$'\t'"$actual_size"$'\t'"$actual_url" \
      && "$actual_id" =~ ^[1-9][0-9]*$ && "$actual_name" == "$name" \
      && "$actual_size" == "$expected_size" \
      && "$actual_url" == "https://api.github.com/repos/${REPO}/releases/assets/${actual_id}" ]] \
      || { echo "GitHub returned an unexpected uploaded asset identity: $result" >&2; return 1; }
    require_draft || return 1
  done

  # Re-list the bound draft before the first deletion. This turns a stale or
  # misleading upload response into a non-destructive failure.
  require_exact_signed_assets \
    || { echo "bound draft is not complete before destructive asset replacement" >&2; return 1; }
  [[ -n "$records" ]] || return 0
  while IFS=$'\t' read -r name asset_id api_url extra; do
    require_draft || return 1
    gh_with_timeout api --method DELETE "repos/${REPO}/releases/assets/${asset_id}" --silent \
      || { echo "could not delete bound draft asset $name ($asset_id)" >&2; return 1; }
    require_draft || return 1
    expected_size="$(wc -c < "$BUNDLE_DIR/$name")"
    result="$(gh_with_timeout api --method POST -H 'Content-Type: application/octet-stream' \
      "${upload_endpoint}?name=${name}" --input "$BUNDLE_DIR/$name" \
      --jq '[.id, .name, (.size|tostring), .url] | @tsv')" \
      || { echo "could not upload replacement for bound draft asset: $name" >&2; return 1; }
    IFS=$'\t' read -r actual_id actual_name actual_size actual_url extra <<<"$result"
    [[ -z "$extra" && "$result" == "$actual_id"$'\t'"$actual_name"$'\t'"$actual_size"$'\t'"$actual_url" \
      && "$actual_id" =~ ^[1-9][0-9]*$ && "$actual_name" == "$name" \
      && "$actual_size" == "$expected_size" \
      && "$actual_url" == "https://api.github.com/repos/${REPO}/releases/assets/${actual_id}" ]] \
      || { echo "GitHub returned an unexpected replacement asset identity: $result" >&2; return 1; }
    require_draft || return 1
  done <<<"$records"
}
if [[ "$TAG" == *-* ]]; then
  expected_prerelease=true
else
  expected_prerelease=false
fi

bind_initial_release
readonly EXPECTED_RELEASE_ID RELEASE_WAS_DRAFT

BASELINE_HIGHEST_TAG="$(highest_stable_release_excluding "$TAG")"
BASELINE_HIGHEST_ID=""
if [[ -n "$BASELINE_HIGHEST_TAG" ]]; then
  BASELINE_HIGHEST_ID="$(resolve_published_stable_release_id "$BASELINE_HIGHEST_TAG")"
fi
BASELINE_LATEST_RELEASE="$(current_latest_release)"
BASELINE_LATEST_TAG=""
BASELINE_LATEST_ID=""
if [[ -n "$BASELINE_LATEST_RELEASE" ]]; then
  read -r BASELINE_LATEST_TAG BASELINE_LATEST_ID BASELINE_LATEST_EXTRA <<<"$BASELINE_LATEST_RELEASE"
  [[ -z "$BASELINE_LATEST_EXTRA" \
    && "$BASELINE_LATEST_RELEASE" == "$BASELINE_LATEST_TAG $BASELINE_LATEST_ID" ]] \
    || { echo "could not bind the initial Latest Release identity: $BASELINE_LATEST_RELEASE" >&2; exit 1; }
fi
RESUMING_ALREADY_LATEST=0
if [[ "$TAG" != *-* && "$RELEASE_WAS_DRAFT" -eq 0 && "$BASELINE_LATEST_TAG" == "$TAG" ]]; then
  [[ "$BASELINE_LATEST_ID" == "$EXPECTED_RELEASE_ID" ]] \
    || { echo "Latest tag $TAG points to Release $BASELINE_LATEST_ID, expected bound Release $EXPECTED_RELEASE_ID" >&2; exit 1; }
  # A previous run completed the promotion. Verification failures during this
  # read-only resume must not demote a release that was already Latest at entry.
  RESUMING_ALREADY_LATEST=1
else
  require_latest_release_exact "$BASELINE_HIGHEST_TAG" "$BASELINE_HIGHEST_ID" "invalid publication baseline"
fi
readonly BASELINE_HIGHEST_TAG BASELINE_HIGHEST_ID BASELINE_LATEST_RELEASE \
  BASELINE_LATEST_TAG BASELINE_LATEST_ID
if [[ "$TAG" != *-* && -n "$BASELINE_HIGHEST_TAG" ]]; then
  stable_tag_gt "$TAG" "$BASELINE_HIGHEST_TAG" \
    || { echo "stable release $TAG must be newer than highest other release $BASELINE_HIGHEST_TAG" >&2; exit 1; }
fi

if (( RELEASE_WAS_DRAFT == 1 )); then
  require_draft
  require_recoverable_draft_assets
  echo ">> [publish 1/4] replace draft with the exact signed bytes"
  replace_bound_draft_assets
  require_draft
  require_exact_signed_assets
  mkdir "$work/draft"
  for name in SHA256SUMS linux-temp-admin-linux-amd64 linux-temp-admin-linux-amd64.sig linux-temp-admin-linux-arm64 linux-temp-admin-linux-arm64.sig; do
    limit=$MAX_METADATA_BYTES
    [[ "$name" != linux-temp-admin-linux-amd64 && "$name" != linux-temp-admin-linux-arm64 ]] \
      || limit=$MAX_BINARY_BYTES
    download_draft_asset "$name" "$limit" "$work/draft/$name"
    cmp "$work/draft/$name" "$BUNDLE_DIR/$name" || { echo "draft asset changed during upload: $name" >&2; exit 1; }
  done
  require_remote_asset_digests

  echo ">> [publish 2/4] publish only after authenticated draft verification"
  require_draft
  require_exact_signed_assets
  require_remote_asset_digests
  require_remote_tag_object
  require_latest_release_exact "$BASELINE_HIGHEST_TAG" "$BASELINE_HIGHEST_ID" \
    "Latest changed during publication preparation"
  if [[ "$TAG" != *-* ]]; then
    # Keep the new stable version off Latest until its public versioned route
    # has passed byte-for-byte and signature verification. Set the restoration
    # guard before the call because a failed response can still follow an
    # applied server-side mutation.
    arm_latest_restoration
  fi
  if ! publish_bound_release; then
    echo "publishing bound Release $EXPECTED_RELEASE_ID failed or returned an invalid response" >&2
    if ! secure_failed_publication_state; then
      echo "CRITICAL: could not confirm or roll back the failed publication; keep it unannounced" >&2
    fi
    exit 1
  fi
else
  echo ">> [publish 1/4] resume exactly matching published release (no asset mutation)"
  require_exact_signed_assets
  require_remote_asset_digests
  echo ">> [publish 2/4] published state already present; continue independent verification"
fi

if ! require_immutable_release; then
  echo "bound Release $EXPECTED_RELEASE_ID did not become the expected immutable publication" >&2
  if ! secure_failed_publication_state; then
    echo "CRITICAL: could not confirm or roll back the mutable publication; keep it unannounced" >&2
  fi
  exit 1
fi
require_remote_tag_object
require_exact_signed_assets
require_remote_asset_digests

public_fetch() {
  local url=$1 out=$2 max=$3 attempt blocks fetch_url
  # Probe the shell unit; exact byte checks also enforce the final partial block.
  blocks="$(file_limit_blocks "$max")" || return 1
  for attempt in 1 2 3 4 5 6; do
    rm -f -- "$out"
    fetch_url="$url"
    if (( attempt >= 4 )); then
      fetch_url="${url}?download=1"
    fi
    if ( ulimit -f "$blocks" || exit 1; timeout -k 5 120 curl -q -fsSL --connect-timeout 10 --max-time 120 \
         --proto '=https' --proto-redir '=https' "$fetch_url" -o "$out" ) \
       && [[ -s "$out" && "$(wc -c < "$out")" -le "$max" ]]; then
      return 0
    fi
    sleep "$attempt"
  done
  return 1
}

verify_public_set() {
  local base=$1 dir=$2 name arch
  mkdir "$dir"
  public_fetch "$base/SHA256SUMS" "$dir/SHA256SUMS" 1048576
  for arch in amd64 arm64; do
    name="linux-temp-admin-linux-${arch}"
    public_fetch "$base/$name" "$dir/$name" 67108864
    public_fetch "$base/$name.sig" "$dir/$name.sig" 256
  done
  for name in SHA256SUMS linux-temp-admin-linux-amd64 linux-temp-admin-linux-amd64.sig linux-temp-admin-linux-arm64 linux-temp-admin-linux-arm64.sig; do
    cmp "$dir/$name" "$BUNDLE_DIR/$name" || { echo "public asset differs: $name" >&2; return 1; }
  done
  ( cd "$dir" && sha256sum -c --strict SHA256SUMS )
  for arch in amd64 arm64; do
    signer_with_timeout verify "$BUNDLE_DIR/RELEASE_SIGNER_PUBKEY" \
      "$dir/linux-temp-admin-linux-${arch}" "$dir/linux-temp-admin-linux-${arch}.sig"
  done
}

echo ">> [publish 3/4] independently verify public versioned assets"
verify_public_set "https://github.com/${REPO}/releases/download/${TAG}" "$work/public-versioned"
if [[ "$TAG" != *-* ]]; then
  echo ">> [publish 4/4] promote and independently verify the stable Latest route"
  if (( RESUMING_ALREADY_LATEST == 0 )); then
    require_latest_release_exact "$BASELINE_HIGHEST_TAG" "$BASELINE_HIGHEST_ID" \
      "Latest changed before final promotion; refusing to overwrite it"
    other_highest="$(highest_stable_release_excluding "$TAG")"
    [[ "$other_highest" == "$BASELINE_HIGHEST_TAG" ]] \
      || { echo "the stable release baseline changed before final promotion" >&2; exit 1; }
    promotion_highest="$(highest_stable_release_excluding "")"
    [[ "$promotion_highest" == "$TAG" ]] \
      || { echo "a higher stable release appeared; refusing to promote $TAG" >&2; exit 1; }
    # Set this before the mutating call: gh can fail after the server applied
    # the update. The EXIT trap must restore even in that ambiguous outcome.
    arm_latest_restoration
    require_immutable_release
    set_latest_by_release_id "$EXPECTED_RELEASE_ID" "$TAG" true
  else
    echo "resuming a previously promoted $TAG after exact asset verification"
  fi

  final_highest="$(highest_stable_release_excluding "")"
  if [[ "$final_highest" != "$TAG" ]]; then
    arm_latest_restoration
    if restore_latest_after_failed_promotion; then
      LATEST_PROMOTION_ATTEMPTED=0
      echo "a higher stable release appeared during Latest promotion; restored the exact highest alternative" >&2
    else
      echo "a higher stable release appeared and immediate Latest restoration failed; the EXIT trap will retry" >&2
    fi
    exit 1
  fi
  require_latest_release_exact "$TAG" "$EXPECTED_RELEASE_ID" \
    "published stable release did not become Latest"
  verify_public_set "https://github.com/${REPO}/releases/latest/download" "$work/public-latest"
  require_remote_tag_object
  require_exact_signed_assets
  require_remote_asset_digests
  final_highest="$(highest_stable_release_excluding "")"
  if [[ "$final_highest" != "$TAG" ]]; then
    arm_latest_restoration
    if restore_latest_after_failed_promotion; then
      LATEST_PROMOTION_ATTEMPTED=0
      echo "a higher stable release appeared during final verification; restored the exact highest alternative" >&2
    else
      echo "a higher stable release appeared and immediate Latest restoration failed; the EXIT trap will retry" >&2
    fi
    exit 1
  fi
  require_latest_release_exact "$TAG" "$EXPECTED_RELEASE_ID" \
    "Latest changed during final verification"
else
  require_remote_tag_object
  require_exact_signed_assets
  require_remote_asset_digests
  other_highest="$(highest_stable_release_excluding "$TAG")"
  [[ "$other_highest" == "$BASELINE_HIGHEST_TAG" ]] \
    || { echo "the highest stable release changed while publishing a prerelease" >&2; exit 1; }
  require_latest_release_exact "$BASELINE_HIGHEST_TAG" "$BASELINE_HIGHEST_ID" \
    "publishing a prerelease unexpectedly changed Latest"
  echo ">> [publish 4/4] prerelease correctly excluded from Latest verification"
fi
require_immutable_release
PUBLISH_COMPLETE=1
echo "published and independently verified: $TAG"
