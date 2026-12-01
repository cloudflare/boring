#!/usr/bin/env bash

set -euo pipefail

offline=0
worktree=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --offline)
      offline=1
      shift
      ;;
    --worktree)
      if [[ "$#" -lt 2 ]]; then
        echo "--worktree requires a path." >&2
        exit 2
      fi
      worktree="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [[ "$#" -ne 1 ]]; then
  echo "Usage: scripts/release.sh [--offline] [--worktree PATH] <LEVEL|VERSION>" >&2
  exit 2
fi

release_target="$1"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
script_workspace_root="$(cd -- "${script_dir}/.." && pwd)"
if [[ -z "${worktree}" ]]; then
  worktree="${script_workspace_root}"
fi
if ! workspace_root="$(cd -- "${worktree}" && git rev-parse --show-toplevel)"; then
  echo "Worktree path is not in a Git worktree: ${worktree}" >&2
  exit 1
fi

script_common_dir="$(cd -- "${script_workspace_root}" && cd -- "$(git rev-parse --git-common-dir)" && pwd -P)"
workspace_common_dir="$(cd -- "${workspace_root}" && cd -- "$(git rev-parse --git-common-dir)" && pwd -P)"
if [[ "${workspace_common_dir}" != "${script_common_dir}" ]]; then
  echo "Worktree path does not belong to this repository: ${worktree}" >&2
  exit 1
fi
cd "${workspace_root}"

for command in cargo git git-cliff; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Required command not found: ${command}" >&2
    exit 1
  fi
done
if ! cargo release --version >/dev/null 2>&1; then
  echo "cargo-release is required; install it with 'cargo install cargo-release'." >&2
  exit 1
fi

workspace_version() {
  local package_id
  package_id="$(cargo pkgid --offline --package boring-sys)"
  package_id="${package_id##*#}"
  printf '%s\n' "${package_id##*@}"
}

current_branch="$(git symbolic-ref --quiet --short HEAD)"
if [[ "${current_branch}" != "master" && "${current_branch}" != "v4.x" ]]; then
  echo "Run this script against master or v4.x, not ${current_branch}." >&2
  exit 1
fi
if [[ "${current_branch}" == "v4.x" ]]; then
  if [[ "${release_target}" == "major" ]]; then
    echo "A major release cannot be prepared from v4.x." >&2
    exit 1
  fi
  if [[ "${release_target}" =~ ^v?([0-9]+)\. && "${BASH_REMATCH[1]}" != "4" ]]; then
    echo "An explicit v4.x release version must have major version 4, not ${release_target}." >&2
    exit 1
  fi
fi
if [[ -n "$(git status --porcelain=v1)" ]]; then
  echo "The worktree must be clean before preparing a release." >&2
  exit 1
fi
if [[ ! -f Cargo.lock ]] || ! git ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
  echo "Cargo.lock must be present and tracked before preparing a release." >&2
  exit 1
fi

if ! previous_version="$(workspace_version)" || [[ -z "${previous_version}" ]]; then
  echo "Could not read the current workspace version." >&2
  exit 1
fi
previous_tag="v${previous_version}"

base_commit="$(git rev-parse HEAD)"
repository_url=""
if (( ! offline )); then
  repository_url="$(sed -n '/^\[workspace\.package\]$/,/^\[/ {
    s/^repository = "\([^"]*\)"$/\1/p
  }' Cargo.toml)"
  if [[ -z "${repository_url}" ]]; then
    echo "Could not read the canonical repository URL from Cargo.toml." >&2
    exit 1
  fi
  if ! git fetch --no-tags "${repository_url}" "refs/heads/${current_branch}"; then
    echo "Could not fetch canonical ${current_branch} from ${repository_url}." >&2
    exit 1
  fi
  base_commit="$(git rev-parse FETCH_HEAD)"
  if [[ "$(git rev-parse HEAD)" != "${base_commit}" ]]; then
    echo "Local ${current_branch} must match canonical ${current_branch} at ${repository_url}." >&2
    exit 1
  fi
  if ! git fetch --no-tags "${repository_url}" \
    "refs/tags/${previous_tag}:refs/tags/${previous_tag}"; then
    echo "Could not fetch previous release tag ${previous_tag} from ${repository_url}." >&2
    exit 1
  fi
fi

if ! previous_tag_commit="$(git rev-parse --verify --quiet "${previous_tag}^{commit}")"; then
  echo "Previous release tag ${previous_tag} is unavailable." >&2
  exit 1
fi
if ! git merge-base --is-ancestor "${previous_tag_commit}" "${base_commit}"; then
  echo "Previous release tag ${previous_tag} is not an ancestor of the release base." >&2
  exit 1
fi

temporary_branch="release-preparation-$$"
git switch -c "${temporary_branch}"

# Keep every Cargo invocation offline. Calling the individual cargo-release
# steps also avoids the top-level command's crates.io publication checks.
export CARGO_NET_OFFLINE=true
release_args=(
  --workspace
  --execute
  --no-confirm
  --allow-branch "${temporary_branch}"
)

if ! cargo release version "${release_target}" "${release_args[@]}" \
  || ! cargo release replace "${release_args[@]}"; then
  echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
  exit 1
fi

# Refresh only workspace package versions in the lockfile, using cached data.
cargo metadata --offline --format-version 1 >/dev/null
cargo metadata --locked --offline --format-version 1 >/dev/null

if ! version="$(workspace_version)" || [[ -z "${version}" ]]; then
  echo "Could not read the released workspace version." >&2
  exit 1
fi
if [[ "${current_branch}" == "v4.x" && "${version}" != 4.* ]]; then
  echo "A v4.x release must have major version 4, not ${version}; inspect ${temporary_branch} before retrying." >&2
  exit 1
fi

release_branch="release/${version}"
if (( ! offline )); then
  if ! remote_refs="$(git ls-remote --refs \
    "${repository_url}" \
    "refs/heads/${release_branch}" \
    "refs/tags/v${version}")"; then
    echo "Could not check canonical release refs at ${repository_url}." >&2
    exit 1
  fi
  if grep -Fq $'\t'"refs/heads/${release_branch}" <<<"${remote_refs}"; then
    echo "Canonical branch ${release_branch} already exists." >&2
    exit 1
  fi
  if grep -Fq $'\t'"refs/tags/v${version}" <<<"${remote_refs}"; then
    echo "Canonical tag v${version} already exists." >&2
    exit 1
  fi
fi

release_range="${previous_tag}..HEAD"
if ! changes="$(git cliff --offline "${release_range}")" \
  || ! git cliff --offline --tag "v${version}" --prepend RELEASE_NOTES "${release_range}"; then
  echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
  exit 1
fi

if [[ -z "${changes}" ]]; then
  echo "git-cliff generated an empty release change list." >&2
  exit 1
fi

git add --update
if ! git commit -m "Release ${version}" -m "${changes}"; then
  echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
  exit 1
fi

git branch -m "${release_branch}"

if [[ -n "$(git status --porcelain=v1)" ]]; then
  echo "Release preparation left uncommitted changes behind." >&2
  exit 1
fi
for path in Cargo.toml Cargo.lock RELEASE_NOTES tokio-boring/README.md; do
  if ! git diff --name-only "${base_commit}..HEAD" | grep -Fxq "${path}"; then
    echo "The release commit did not update ${path}." >&2
    exit 1
  fi
done

if (( offline )); then
  preparation_summary="without network access"
else
  preparation_summary="from canonical ${current_branch}"
fi

cat <<EOF
Prepared ${release_branch} ${preparation_summary}. Inspect the release commit,
then publish the branch and open its PR manually:

  git push --set-upstream origin ${release_branch}
  gh pr create --base ${current_branch} --head ${release_branch} --title "Release ${version}" --body ""
EOF
