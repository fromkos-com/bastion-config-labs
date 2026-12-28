# LAB-001: your AI agent runs this lab, you approve with a YubiKey

This lab is a prompt, not a manual. Your own AI agent deploys Bastion Config in your AWS account, guides you through a short, approved, read-only PostgreSQL session, collects the evidence and removes what it created. You make the decisions and touch the keys.

## You need two things

1. **A subscription to [Bastion Config on AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-aca6em34k2q4s)**, in the AWS account you will use. The software is free for the first 30 days, for one instance, so you have 30 days to try the labs.
2. **Two physical YubiKeys. Two are enough.** For example, two of the model "YubiKey 5C NFC" (USB-C) or "YubiKey 5 NFC" (USB-A). Keys of another make are refused.

**Every lab requires at least two physical YubiKeys compatible with Bastion.** Your agent checks most of the rest, in your AWS account and on your computer, before it creates anything, and tells you what is missing. The details are in [Before you start](#before-you-start).

AWS bills you for the servers, disks and load balancer a lab creates, from the first hour. The hourly software fee starts when the 30 days end, unless you cancel the subscription before then.

**Time: about 1 hour 20 minutes**, and about 15 minutes more to remove everything.

## Who sees your data

- **We don't.** The lab sends nothing to us and gives us no access to your AWS account. AWS Marketplace shows us that you subscribed, as it does for every seller.
- **No AWS keys to hand over.** The lab never asks for them; it uses the AWS sign-in already on your computer. Use a short-lived one (AWS IAM Identity Center, SSO), not a permanent access key.
- **Passwords stay out of the chat.** The lab generates them, keeps them in your computer's own secret store and fills them in for you.
- **Your AI provider sees what your agent reads:** account and resource ids, names, audit records and the lab's synthetic rows.
- **Use a separate AWS account for evaluation**, with nothing of value in it. You approve the exact plan before the lab creates anything.

## Start

Open this directory in your agent:

```bash
git clone https://github.com/fromkos-com/bastion-config-labs
cd bastion-config-labs/labs/jit-postgresql
claude
```

Give it this one prompt:

> Start LAB-001 and guide me through a Bastion Config JIT session. I have at least two physical YubiKeys compatible with Bastion.

`claude` starts Claude Code, the agent we ran this lab with. Another agent needs to read repository files, run commands and use MCP servers.

The agent does the operational work. People press the buttons that belong to them in their own window, touch their own YubiKeys when prompted (including the device PIN or user verification where required), and make their own decisions, such as approvals and sign-off. At the end the buyer checks some audit records in their own AWS console. People do not run shell commands, edit configuration or perform teardown.

## What this package is

This package lets your own AI agent deploy and evaluate Bastion Config in your own AWS account. Bastion itself runs only from your AWS Marketplace subscription; the local CLI and stdio MCP server in this package are orchestration tools, not a local edition of the product. You supply the compute, the AI usage, the identities and the YubiKeys, and you keep all evidence. Nothing is uploaded to the vendor.

This version is built for Bastion Config 0.2.566. We ran it end to end on that release on 2026-12-27, from this repository, and every required case passed. The optional cases JIT-05 and JIT-09 were not tested. The run was accepted with one exception: an AWS call made for other work, with the identity the lab was using. The steps corrected after that run are covered by the package's automated tests, not by a second run.

## Before you start

- At least two physical YubiKeys compatible with Bastion: the installation owner's two. For example, two of the model "YubiKey 5C NFC" (USB-C) or "YubiKey 5 NFC" (USB-A). Keys of another make are refused. Two keys are enough to get to know the system: register the spare one for each administrator in the lab. In production, give every administrator a key of their own.
- An active AWS Marketplace subscription to Bastion, in its free 30 days or paid, for the AWS account you will use. You manage the subscription, its legal acceptance and its later cancellation; the agent does not subscribe or unsubscribe.
- AWS credentials from the standard credential chain (an AWS profile or SSO session). The tools never prompt for credentials.
- A Bastion release that builds PostgreSQL itself. `labs doctor` checks the release and says so if it cannot.
- A computer with macOS or Linux, Google Chrome, Node.js 22 or later, Python 3.12 or later, AWS CLI v2 and its Session Manager plugin. On Linux, also a Secret Service with secret-tool.
- In `us-east-1` of that AWS account: a VPC, two public subnets in different Availability Zones, a private subnet with outbound internet access through a NAT gateway or equivalent, and a public hosted zone the lab may use. `labs doctor` does not check the private subnet's outbound access.
- Current hourly prices for the cost lines of the evaluation config. The example file holds zeros, and the lab does not check them: the estimate you approve is only as good as these numbers. The run costs money for software and AWS resources.

The agent installs the runtime dependencies with `npm ci --ignore-scripts --omit=dev` and runs `labs doctor` before any AWS write. `labs doctor` is read-only and checks most of the prerequisites above. It cannot prove that the YubiKeys are there: it checks only what you declare.

## What is in this package

| Path | Purpose |
|---|---|
| `src/` | The `labs` CLI (`src/cli.js`), the stdio MCP server (`src/mcp.js`) and their workers |
| `schemas/` | JSON schemas for the lab manifest, scenario, evaluation config, roster and run state |
| `iac/lab1/` | The pinned release profile, control and cleanup templates. Set `bastion.release` to `latest` or an exact version in the evaluation config to evaluate another release; it is accepted only if its Marketplace image is found and its template has the shape this lab was built for |
| `labs/lab-001-jit-setup/` | The lab manifest and the expected results for the pinned Bastion release |
| `tools/verify.py` | Independent check of an evidence export |
| `examples/` | Placeholder evaluation config and roster to copy and fill in |
| `DIST-MANIFEST.json` | The SHA-256 of every file in this package and the Bastion release it targets |

## Your data stays yours

Run state and evidence are stored in your AWS account and on your machine, and cleanup runs in your account. What the agent reads during the run (for example account and resource ids, people's names from the roster, audit records and synthetic rows) also goes to the AI provider you chose. The lab deploys fresh synthetic resources only and never connects to an existing production database. Scheduled cleanup is installed in your account before paid resources are launched, and teardown is verified.

## What to know before you agree

- **The agent works on your computer.** Its tools refuse the controls that belong to a person, but an agent with a shell could go around them. Use an evaluation account, and read each prompt before you touch a key. All administrator windows run on this one computer, and the tools fill the generated passwords, so the lab shows separate duties but is not a model for production.
- **Approvals given in chat** are written down by the agent. A key touch in Bastion is the proof that a person approved there.
- **Creating the installation needs broad rights.** While the lab runs, the role that creates it can change and delete resources that are not the lab's: EC2, load balancers, S3 buckets, log groups, Systems Manager parameters, queues, alarms and certificates in the chosen region, and DNS records and hosted zones in the account. Use an AWS account that holds nothing else you need. The cleanup role can delete only this run's stacks, servers, disks, logs and buckets; in your public hosted zone it can delete CNAME records, and it deletes only the one that validated this run's certificate.
- **Scheduled cleanup starts when the run's time ends and tries for six hours.** If it is still blocked then, for example by a change made by hand, it stops, and the resources keep costing money until they are removed. Ask the agent for the lab's status at the end, and check the account yourself.

This package is licensed under the Apache License 2.0; see `LICENSE`. Bastion Config itself is licensed separately, through AWS Marketplace.
