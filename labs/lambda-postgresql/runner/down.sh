#!/usr/bin/env bash
# Removes the runner, its download and the stored GitHub token.
set -euo pipefail
cd "$(dirname "$0")"
: "${BUCKET:?set BUCKET to the bucket up.sh used}" "${AWS_REGION:?set AWS_REGION}"
token_parameter="${GITHUB_TOKEN_PARAMETER:-/bastion-lab/github-runner-token}"
TF_VAR_remotepoint_url=https://unused.invalid
TF_VAR_remotepoint_sha256="$(printf '0%.0s' {1..64})"
export TF_VAR_remotepoint_url TF_VAR_remotepoint_sha256
terraform destroy -input=false "$@"
aws s3 rm "s3://$BUCKET/bastion-lab/remotepoint"
aws ssm delete-parameter --name "$token_parameter"
