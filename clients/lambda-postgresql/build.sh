#!/usr/bin/env bash
# Build a Lambda package: the handler, and rp-sidecar from the Bastion Config agent
# image that agent.env names. Needs Docker; uses no AWS account.
#
#   ./build.sh typescript [output.zip]    runtime nodejs22.x
#   ./build.sh rust       [output.zip]    runtime provided.al2023
#
# The output defaults to .build/app.zip beside this script. RP_IMAGE overrides
# the image.
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd)"
language="${1:-}"
case "$language" in
  typescript | rust) ;;
  *) echo "usage: ./build.sh typescript|rust [output.zip]" >&2; exit 2 ;;
esac
output="${2:-$here/.build/app.zip}"
[[ "$output" = /* ]] || output="$PWD/$output"

# shellcheck source=agent.env
. "$here/agent.env"
export RP_IMAGE="${RP_IMAGE:-bastionsecurity/remotepoint@$RP_IMAGE_DIGEST}"
exec "$here/$language/build-package.sh" "$output"
