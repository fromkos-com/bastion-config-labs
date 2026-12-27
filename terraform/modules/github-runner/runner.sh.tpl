#!/bin/bash
# One single-job GitHub Actions runner.
# Installs the runner, Terraform and remotepoint (each checked against its
# SHA-256), asks GitHub for a just-in-time configuration, runs ONE job and
# powers off; the instance then terminates and the Auto Scaling group starts
# the next one. Whatever happens, the instance ends: it never takes a second job.
# What it says goes to the instance's system log (EC2 console: Monitor and
# troubleshoot, Get system log); a runner that could not start waits five minutes
# before it ends, so its reason can be read and GitHub is not asked in a loop.
set -euo pipefail
exec > >(tee /dev/console) 2>&1
finish() {
  code=$?
  if [ "$code" -ne 0 ]; then
    echo "bastion-runner: stopped with exit code $code; this instance ends in five minutes"
    sleep 300
  fi
  shutdown -h now
}
trap finish EXIT

dnf -y -q install libicu jq unzip iptables-nft >/dev/null

fetch() { # url sha256 destination
  curl -fsSL --proto '=https' --retry 5 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet -
}

fetch "${remotepoint_url}" "${remotepoint_sha256}" /usr/local/bin/remotepoint
chmod 0755 /usr/local/bin/remotepoint
chown root:root /usr/local/bin/remotepoint

fetch "https://releases.hashicorp.com/terraform/${terraform_version}/terraform_${terraform_version}_linux_amd64.zip" \
  "${terraform_sha256}" /tmp/terraform.zip
unzip -q -o /tmp/terraform.zip terraform -d /usr/local/bin && rm -f /tmp/terraform.zip

useradd --create-home --shell /bin/bash runner
install -d -o runner -g runner /home/runner/actions-runner
fetch "https://github.com/actions/runner/releases/download/v${runner_version}/actions-runner-linux-x64-${runner_version}.tar.gz" \
  "${runner_sha256}" /tmp/runner.tgz
tar -xzf /tmp/runner.tgz -C /home/runner/actions-runner && rm -f /tmp/runner.tgz
chown -R runner:runner /home/runner/actions-runner

scope="${github_scope}"
case "$scope" in
  */*) api="https://api.github.com/repos/$scope/actions/runners/generate-jitconfig" ;;
  *) api="https://api.github.com/orgs/$scope/actions/runners/generate-jitconfig" ;;
esac
instance="$(curl -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token \
  | xargs -I{} curl -fsS -H 'X-aws-ec2-metadata-token: {}' http://169.254.169.254/latest/meta-data/instance-id)"
labels="$(jq -cn --arg labels '${runner_labels}' '$labels | split(",")')"
request="$(jq -cn --arg name "${runner_name}-$instance" --argjson labels "$labels" \
  '{name: $name, runner_group_id: 1, labels: $labels, work_folder: "_work"}')"

# The registration token is read, used once and dropped: the job never sees it.
# A refusal is said with GitHub's own words; an acceptance holds the runner's
# credential, so it is never printed.
reply="$(aws ssm get-parameter --region "${region}" --name "${token_parameter}" --with-decryption \
    --query Parameter.Value --output text \
  | curl -sS -X POST "$api" -H 'Accept: application/vnd.github+json' -w '\n%%{http_code}' \
      -H 'X-GitHub-Api-Version: 2022-11-28' -H @<(sed 's/^/Authorization: Bearer /') -d "$request")"
status="$(tail -n 1 <<<"$reply")"
if [ "$status" != 201 ]; then
  echo "bastion-runner: GitHub refused to register a runner for $scope: HTTP $status," \
    "$(sed '$d' <<<"$reply" | jq -r '.message // "no message"' 2>/dev/null || echo 'no message')"
  echo "bastion-runner: check the token in ${token_parameter}: it needs Administration read and write" \
    "on the repository, or Self-hosted runners read and write on the organisation, and must not have expired"
  exit 1
fi
jit="$(sed '$d' <<<"$reply" | jq -r .encoded_jit_config)"
unset reply
echo "bastion-runner: registered with GitHub, waiting for one job"

# The job must not become this instance: its role reads the token that registers
# runners. Without this rule any job could ask the instance for the role.
iptables -I OUTPUT -d 169.254.169.254 -m owner --uid-owner runner -j REJECT
if sudo -u runner curl -s -o /dev/null --max-time 3 http://169.254.169.254/; then
  echo "bastion-runner: the job's user can still reach the instance's credentials; no job is taken"
  exit 1
fi

cd /home/runner/actions-runner
sudo -u runner --preserve-env=PATH ./run.sh --jitconfig "$jit"
