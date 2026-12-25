#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
output="${1:?usage: build-package.sh /absolute/path/to/function.zip}"
[[ "$output" = /* ]] || { echo "ERROR: output path must be absolute" >&2; exit 2; }
image="bastion-lambda-postgresql-rust:local"
rp_image="${RP_IMAGE:?RP_IMAGE must be set by build.sh, which reads it from agent.env}"

docker build --platform linux/amd64 --build-arg "RP_IMAGE=$rp_image" -t "$image" .
container="$(docker create --platform linux/amd64 "$image" /unused)"
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
mkdir -p "$(dirname "$output")"
docker cp "$container:/function.zip" "$output"
echo "Built $output with $rp_image"
