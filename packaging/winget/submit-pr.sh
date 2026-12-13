#!/usr/bin/env bash
# Open (or update) a version-bump PR on microsoft/winget-pkgs from rendered manifests.
# Uses the GitHub Git Data API so the runner does not have to clone winget-pkgs.
# Usage: submit-pr.sh <version> <manifest-dir>
# Requires GH_TOKEN (classic PAT with public_repo scope for the fork owner).
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <version> <manifest-dir>" >&2
  exit 2
fi

version="$1"
manifest_dir="$2"
fork_owner="${WINGET_FORK_OWNER:-cloudchristoph}"
fork_repo="${fork_owner}/winget-pkgs"
upstream_repo="microsoft/winget-pkgs"
pkg_id="cloudchristoph.az-firewall-watch"
branch="${pkg_id}-${version}"
manifest_path="manifests/c/cloudchristoph/az-firewall-watch/${version}"
title="New version: ${pkg_id} version ${version}"

manifests=(
  "${pkg_id}.yaml"
  "${pkg_id}.installer.yaml"
  "${pkg_id}.locale.en-US.yaml"
)

for name in "${manifests[@]}"; do
  if [ ! -f "${manifest_dir}/${name}" ]; then
    echo "Missing rendered manifest: ${manifest_dir}/${name}" >&2
    exit 1
  fi
done

# Sync the fork's master branch with upstream microsoft/winget-pkgs.
gh api -X POST "repos/${fork_repo}/merge-upstream" -f branch=master >/dev/null
base_sha="$(gh api "repos/${fork_repo}/git/ref/heads/master" --jq .object.sha)"

# Upload the three manifests as blobs and assemble the tree entry list.
tree_entries='[]'
for name in "${manifests[@]}"; do
  content_b64="$(base64 < "${manifest_dir}/${name}" | tr -d '\n')"
  blob_sha="$(
    jq -n --arg content "$content_b64" '{content: $content, encoding: "base64"}' \
      | gh api -X POST "repos/${fork_repo}/git/blobs" --input - --jq .sha
  )"
  tree_entries="$(
    jq -n \
      --argjson entries "$tree_entries" \
      --arg path "${manifest_path}/${name}" \
      --arg sha "$blob_sha" \
      '$entries + [{path: $path, mode: "100644", type: "blob", sha: $sha}]'
  )"
done

tree_sha="$(
  jq -n --arg base_tree "$base_sha" --argjson tree "$tree_entries" \
    '{base_tree: $base_tree, tree: $tree}' \
    | gh api -X POST "repos/${fork_repo}/git/trees" --input - --jq .sha
)"

commit_sha="$(
  jq -n --arg message "$title" --arg tree "$tree_sha" --arg parent "$base_sha" \
    '{message: $message, tree: $tree, parents: [$parent]}' \
    | gh api -X POST "repos/${fork_repo}/git/commits" --input - --jq .sha
)"

# Create or force-update the release branch on the fork.
if gh api "repos/${fork_repo}/git/ref/heads/${branch}" >/dev/null 2>&1; then
  gh api -X PATCH "repos/${fork_repo}/git/refs/heads/${branch}" \
    -f sha="$commit_sha" -F force=true >/dev/null
else
  gh api -X POST "repos/${fork_repo}/git/refs" \
    -f ref="refs/heads/${branch}" -f sha="$commit_sha" >/dev/null
fi

# Reuse an existing open PR if this workflow is re-run for the same tag.
existing_pr="$(
  gh pr list --repo "$upstream_repo" --state open --head "${fork_owner}:${branch}" \
    --json url --jq '.[0].url // empty'
)"
if [ -n "$existing_pr" ]; then
  echo "Updated existing winget-pkgs PR: ${existing_pr}"
  exit 0
fi

pr_url="$(
  gh pr create \
    --repo "$upstream_repo" \
    --base master \
    --head "${fork_owner}:${branch}" \
    --title "$title" \
    --body "Automated version update for **${pkg_id}** **${version}**.

Release: https://github.com/cloudchristoph/az-firewall-watch/releases/tag/v${version}"
)"
echo "Opened winget-pkgs PR: ${pr_url}"
