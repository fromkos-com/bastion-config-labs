#!/usr/bin/env bash
# Starts the runner. Needs Docker, Terraform, the AWS CLI with AWS_REGION set,
# and BUCKET: a private S3 bucket of yours.
#
# remotepoint comes from the Bastion Config agent image that agent.env names. It goes
# to the bucket, and the runner downloads it by a link that lives at most 12
# hours, so run this again on another day.
set -euo pipefail
cd "$(dirname "$0")"
: "${BUCKET:?set BUCKET to a private S3 bucket of yours}" "${AWS_REGION:?set AWS_REGION}"
# shellcheck source=../../../clients/lambda-postgresql/agent.env
. ../../../clients/lambda-postgresql/agent.env

mkdir -p .build
container="$(docker create --platform linux/amd64 "bastionsecurity/remotepoint@$RP_IMAGE_DIGEST" /unused)"
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker cp "$container:/bastion/remotepoint" .build/remotepoint

object="s3://$BUCKET/bastion-lab/remotepoint"
aws s3 cp --only-show-errors .build/remotepoint "$object"
TF_VAR_remotepoint_url="$(aws s3 presign "$object" --expires-in 43200)"
TF_VAR_remotepoint_sha256="$(openssl dgst -sha256 -r .build/remotepoint | cut -d' ' -f1)"
export TF_VAR_remotepoint_url TF_VAR_remotepoint_sha256
terraform init -input=false
terraform apply -input=false "$@"
