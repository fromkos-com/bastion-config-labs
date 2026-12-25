#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

OUTPUT="${1:?usage: build-package.sh /absolute/path/to/function.zip}"
[[ "$OUTPUT" = /* ]] || { echo "ERROR: output path must be absolute" >&2; exit 2; }
command -v docker >/dev/null || { echo "ERROR: Docker is required" >&2; exit 1; }

image="bastion-lambda-postgresql-typescript:local"
docker build --platform linux/amd64 \
  --build-arg "RP_IMAGE=${RP_IMAGE:?RP_IMAGE must be set by build.sh, which reads it from agent.env}" \
  --tag "$image" .
container="$(docker create --platform linux/amd64 "$image" /unused)"
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
mkdir -p "$(dirname "$OUTPUT")"
docker cp "$container:/function.zip" "$OUTPUT"
[ -s "$OUTPUT" ] || { echo "ERROR: package was not created" >&2; exit 1; }
echo "Lambda package: $OUTPUT"
