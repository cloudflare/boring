#!/usr/bin/env bash

set -euo pipefail

usage() {
  echo "Usage: scripts/update-boringssl.sh [COMMIT-ISH]" >&2
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi
if [[ "$#" -gt 1 ]]; then
  usage
  exit 2
fi
if [[ "${1:-}" == -* ]]; then
  echo "Unknown option: $1" >&2
  usage
  exit 2
fi

commitish="${1:-}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
workspace_root="$(cd -- "${script_dir}/.." && pwd)"
submodule_path="boring-sys/deps/boringssl"
cd "${workspace_root}"

previous_commit="$(git rev-parse --verify "HEAD:${submodule_path}")"
git submodule update --init -- "${submodule_path}"

submodule_git() (
  cd "${submodule_path}"
  git "$@"
)

if ! submodule_git diff --quiet || ! submodule_git diff --cached --quiet; then
  echo "The BoringSSL submodule has uncommitted changes." >&2
  exit 1
fi

default_ref="$(submodule_git ls-remote --symref origin HEAD | awk '$1 == "ref:" { print $2; exit }')"
if [[ "${default_ref}" != refs/heads/* ]]; then
  echo "Unable to determine BoringSSL's default branch." >&2
  exit 1
fi
default_branch="${default_ref#refs/heads/}"

submodule_git fetch --tags origin "+${default_ref}:refs/remotes/origin/${default_branch}"
default_commit="$(submodule_git rev-parse --verify "refs/remotes/origin/${default_branch}^{commit}")"

if [[ -z "${commitish}" ]]; then
  target_commit="${default_commit}"
elif target_commit="$(submodule_git rev-parse --verify "${commitish}^{commit}" 2>/dev/null)"; then
  :
elif target_commit="$(submodule_git rev-parse --verify "refs/remotes/origin/${commitish}^{commit}" 2>/dev/null)"; then
  :
else
  if ! submodule_git fetch --tags origin "${commitish}"; then
    echo "Unable to resolve BoringSSL commit-ish: ${commitish}" >&2
    exit 1
  fi
  target_commit="$(submodule_git rev-parse --verify "FETCH_HEAD^{commit}")"
fi

print_divergence() {
  local label="$1"
  local base_commit="$2"
  local ahead
  local base_description
  local behind
  local divergence
  base_description="$(submodule_git describe --tags --match '0.*' --always --abbrev=12 "${base_commit}")"
  read -r ahead behind <<< "$(submodule_git rev-list --left-right --count "${target_commit}...${base_commit}")"
  if [[ "${behind}" -eq 0 && "${ahead}" -eq 0 ]]; then
    return
  elif [[ "${behind}" -eq 0 ]]; then
    divergence="${ahead} ahead"
  elif [[ "${ahead}" -eq 0 ]]; then
    divergence="${behind} behind"
  else
    divergence="${behind} behind, ${ahead} ahead"
  fi
  echo "Divergence from ${label} (${base_description}): ${divergence}."
}

print_divergence "${default_branch}" "${default_commit}"
print_divergence "previous pin" "${previous_commit}"

print_commit_list() {
  local label="$1"
  local revision_range="$2"
  if [[ "$(submodule_git rev-list --count "${revision_range}")" -eq 0 ]]; then
    return
  fi
  echo "${label}:"
  submodule_git --no-pager log --reverse --format='  %h %s' "${revision_range}"
}

print_commit_list "Dropped commits from previous pin" "${target_commit}..${previous_commit}"
print_commit_list "Added commits relative to previous pin" "${previous_commit}..${target_commit}"

if ! submodule_git merge-base --is-ancestor "${target_commit}" "${default_commit}"; then
  echo "warning: ${target_commit} is not on BoringSSL's default branch (${default_branch})." >&2
fi

# BoringSSL's documented periodic release version scheme is 0.YYYYMMDD.N.
release_tags="$(submodule_git tag --points-at "${target_commit}" | grep -E '^0\.[0-9]{8}\.[0-9]+$' || true)"
if [[ -z "${release_tags}" ]]; then
  echo "warning: ${target_commit} does not have a BoringSSL release tag." >&2
else
  echo "BoringSSL release tag(s): ${release_tags//$'\n'/, }"
fi

target_description="$(submodule_git describe --tags --match '0.*' --always --abbrev=12 "${target_commit}")"
pin_line='^//! \[[^]]+\]\(https://github\.com/google/boringssl/commit/[0-9a-f]{40}\)\.$'
pin_count="$(grep -Ec "${pin_line}" boring/src/lib.rs || true)"
if [[ "${pin_count}" -ne 1 ]]; then
  echo "Expected exactly one BoringSSL pin in boring/src/lib.rs, found ${pin_count}." >&2
  exit 1
fi

submodule_git checkout --detach "${target_commit}"
sed -E -i.bak \
  "s#${pin_line}#//! [\`${target_description}\`](https://github.com/google/boringssl/commit/${target_commit}).#" \
  boring/src/lib.rs
rm boring/src/lib.rs.bak

echo "Updated BoringSSL to ${target_commit}; changes remain unstaged."
