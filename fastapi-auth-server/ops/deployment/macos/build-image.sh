#!/usr/bin/env bash
# Build the SSO image for this machine's architecture (arm64 on Apple Silicon)
# from one exact commit, the same way the Ubuntu deploy kit does.
#   ./build-image.sh 76db0ec
set -euo pipefail

commit=${1:?usage: build-image.sh <commit>}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
full=$(git -C "$repo" rev-parse --verify "${commit}^{commit}")
short=${full:0:7}
tag=${SSO_IMAGE_TAG:-"wiseacct-sso-fastapi:cutover-${short}"}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$repo" archive "$full" fastapi-auth-server | tar -x -C "$work"

docker build --build-arg "SOURCE_REVISION=${full}" -t "$tag" "$work/fastapi-auth-server"

arch=$(docker image inspect -f '{{.Architecture}}' "$tag")
revision=$(docker run --rm "$tag" sh -c 'printf %s "$WISE_SSO_SOURCE_REVISION"')
[ "$revision" = "$full" ] || { echo "revision mismatch: $revision" >&2; exit 1; }
echo "built $tag arch=$arch revision=$full"
