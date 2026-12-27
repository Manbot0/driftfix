# 🛰️ driftfix

> A **read-only, scenario-driven** [Model Context Protocol](https://modelcontextprotocol.io)
> server for AWS incident response.

![AWS: read-only](https://img.shields.io/badge/AWS-read--only-brightgreen)
![Playbooks: deterministic](https://img.shields.io/badge/playbooks-deterministic-blue)
![Detection: behavioural](https://img.shields.io/badge/detection-behavioural-orange)
![Tests: hermetic](https://img.shields.io/badge/tests-hermetic-success)
![Protocol: MCP](https://img.shields.io/badge/protocol-MCP-6E56CF)

The agent picks a **scenario**, not a sequence of API calls. Each scenario is a
deterministic playbook of ordered, read-only steps — so every investigation is
reproducible, cheap on the model, and safe to point at a live account.

<p align="center">
  <img src="docs/pipeline.svg" alt="The driftfix workflow as a tree. The agent always orients first with baseline_account and assess_logging_coverage, then picks ONE interchangeable targeted scenario by the lead — here compromised_credential, with imds_exposure, detect_foothold and guardduty_signatures as alternatives. The chosen scenario runs its fixed read-only steps (CloudTrail LookupEvents, Describe/Get/List, merge timeline) into an evidence bundle of findings, timeline and audit trail, then an advisory recommend_containment the human runs. Orient always; one targeted scenario; read-only, deterministic, containment advised but never run." width="840">
</p>

> **Status:** early (0.1.0). The tests use fake AWS clients; they do not show
> that the detections have been validated against live CloudTrail logs. Read
> [Limits](#%EF%B8%8F-limits-read-before-trusting-a-quiet-result) before relying
> on a quiet result.

---

## ✨ Design principles

- 🔒 **Strictly read-only.** Every AWS client is wrapped by a guard
  (`readonly_guard.py`) that refuses any operation whose name is not a read-only
  verb (Describe / Get / List / Lookup / …). Enforcement sits at the botocore
  layer, so it covers paginators and waiters too and fires *before* any request
  leaves the machine. Pair it with the read-only IAM policy in
  [`policies/`](policies/README.md), which enforces the same thing on the AWS side.
- 🎯 **Deterministic over free-form.** The model chooses a scenario; the API-call
  sequence is fixed in code. Less token burn, fewer wrong turns, reproducible
  evidence.
- 🧾 **Transparent.** Every run returns an audit trail of each AWS call made, its
  parameters, and *why* — alongside findings and a merged timeline.
- 🧬 **Behavioural, not IOC-driven.** Detections match on families of AWS API
  actions, which stay stable across campaigns, and there is no IOC feed of
  known-bad addresses. A few checks do also read the source IP or user agent
  (off-instance credential use, pentest-distro and Lambda user agents).
- ⚖️ **Outcome-aware severity.** A finding reads the CloudTrail `errorCode`: a
  call that *succeeded* scores at full severity, while one that *failed or was
  denied* (`AccessDenied`, …) is downgraded and relabelled an **attempt** — so a
  wall of denied probes never reads as a completed breach. The acting principal
  and the error are kept in every finding's evidence.
- 🤫 **Allowlist known-benign actors.** Routine automation (a CI/CD deploy role,
  an operations source network, a change-management user-agent) legitimately
  performs the very actions scenarios hunt for. Pass an `allowlist`
  (`principals` / `source_ips` (IPs or CIDRs) / `user_agents`) to any of
  `run_service_playbook`, `investigate_compromised_credential`, `detect_foothold`
  or `detect_guardduty_signatures`, and events attributable only to those actors
  are **recorded but suppressed** — they stop raising findings without blinding
  the scenario, since the analysis is still scored on the remaining events and an
  allowlisted-but-compromised actor stays visible in the evidence (under an
  `allowlist_suppressed` finding, or the service playbook's suppression record).
  For finer control, `pairs` scopes a principal to specific actions —
  `{"principal": "ci-deployer", "actions": ["AttachRolePolicy", "PutRolePolicy"]}`
  trusts the deploy role for policy attaches only, so a `StopLogging` or
  `CreateAccessKey` by that same role still fires.
- 🔑 **Flexible auth.** Standard boto3 credential chain: static keys, a named
  profile, environment variables, or an assumed role.

---

## 🧰 Tools at a glance

| Tool | What it does |
|---|---|
| 🪪 `investigate_compromised_credential` | Walk the attack chain for a suspected-leaked access key. |
| 🧭 `baseline_account` | Baseline an account from scratch (the "hunter"), multi-region. |
| 🦶 `detect_foothold` | Find how an attacker is maintaining access (IAM-focused). |
| 🔧 `investigate_imds_exposure` | IMDS exposure + instance-role credential theft. |
| 🛰️ `detect_guardduty_signatures` | GuardDuty-equivalent exact-match signatures over management events. |
| 🖥️ `investigate_ec2_host` | Host-level reach via SSM: reachability, read inventory, and a (never-executed) collection plan. |
| ⚡ `collect_ec2_host` | Opt-in executor: runs the **fixed, read-only** host collection on a named host via SSM. The one non-read-only tool. |
| 📚 `list_service_playbooks` | List the services that have a per-service playbook. |
| ▶️ `run_service_playbook` | Run one service's behavioural playbook against CloudTrail. |
| 🔦 `assess_logging_coverage` | Enumerate logging posture; label every scenario covered vs blind. |
| 🛡️ `recommend_containment` | Turn any findings into advisory containment steps + CLI. |

The first six are **hand-built, read-only scenarios** (bespoke, multi-step
logic); `collect_ec2_host` is the one opt-in **executor** (still only the fixed,
read-only host-collection commands — see below). The
service playbooks are a **spec-driven library** (one data file per service).
`recommend_containment` works on their evidence bundles (see
[its section](#%EF%B8%8F-containment-operator--recommend_containment) for which
findings have steps). Every tool has an example under
[Tool usage examples](#-tool-usage-examples).

---

## 🤖 For MCP agents — how to leverage this server

Hello! If you're an AI agent with these tools, here's how to use them well.

**What this is.** A read-only AWS incident-response assistant. You pick a
*scenario* (a whole investigation); the server runs a fixed, ordered set of
read-only AWS calls and hands back a structured **evidence bundle** — findings
with severities, a merged timeline, and an audit trail of every call it made and
why. You reason over that bundle; you don't drive AWS call-by-call.

**Two guarantees you can rely on and relay to the user:**
- **Read-only by default.** Every *investigation* tool only reads. A mutating
  call is refused at the botocore layer before it leaves the machine, so it's safe
  to point at a live account mid-incident. The sole exception is the opt-in
  `collect_ec2_host` executor (below); nothing else changes anything, in AWS or on
  a host.
- **Hosts: plan by default, execute only on request.** `investigate_ec2_host`
  *builds* the exact SSM `SendCommand` to collect host evidence but never runs it.
  To actually collect, `collect_ec2_host` issues that `SendCommand` — but only to
  run a **fixed, read-only** command set (never caller-supplied), only on hosts you
  name, and only with `confirm=True`. It gathers host state; it changes nothing on
  the box. That one `SendCommand` is the server's only non-read-only AWS action,
  gated behind an explicit, audited grant.

**A sensible workflow:**
1. **Orient first.** With no specific lead, start with `baseline_account` (what
   exists and what deviates) or `assess_logging_coverage` (is the logging that
   would reveal activity even on?). Coverage matters: a "quiet" result only means
   something if the logs are there — read each finding's coverage note.
2. **Go targeted.** Match the lead to a scenario:
   - Leaked/suspect access key → `investigate_compromised_credential`
   - "Is attacker persistence present?" → `detect_foothold`
   - EC2/metadata or stolen instance-role creds → `investigate_imds_exposure`
   - "Run the GuardDuty-style checks" → `detect_guardduty_signatures`
   - "Can we look at the box?" (host compromise) → `investigate_ec2_host` to
     confirm reach and get the plan, then `collect_ec2_host` (with `confirm=True`)
     to actually run the fixed read-only collection on the named instance(s)
   - A specific service (S3, IAM, KMS, EventBridge, CloudWatch Logs, …) →
     `list_service_playbooks` then `run_service_playbook`
3. **Explain coverage honestly.** Management-event scenarios are readable for the
   last 90 days via CloudTrail event history even with no trail; data-event
   scenarios need data-event logging and are reported blind otherwise. Don't
   present a blind scenario's silence as all-clear.
4. **Recommend, don't act.** Feed any bundle to `recommend_containment` for
   advisory steps with exact CLI. These are for the **human** to review and run —
   this server executes nothing. Surface them; don't imply they've been applied.

**Reading a bundle:** sort findings by `severity` (`critical` → `info`), use
`timeline` to reconstruct the sequence, and cite the `actions` audit trail when
you explain what was checked. Scenarios are deterministic — same inputs, same
findings — so you can re-run to confirm.

**Scope & cost:** prefer a targeted scenario over `baseline_account` when you
have a lead; pass `regions` or a shorter `lookback_days` to bound big sweeps
(and watch for a truncation finding that says the sample was partial).

---

## 🔍 Scenario tools

### 🪪 `investigate_compromised_credential`

Given a suspected-leaked access key, walks the canonical leaked-credential
attack chain:

1. **identify_principal** — whose key is it, last used when/where?
2. **collect_activity** — CloudTrail management events attributed to the key,
   swept across every enabled region **us-east-1 first** (where global IAM/STS
   events surface), so the persistence/privesc chain isn't missed when the
   default region differs (see [Limits](#%EF%B8%8F-limits-read-before-trusting-a-quiet-result)).
3. **source_analysis** — distinct source IPs / user agents (fan-out signal).
4. **persistence_check** — new users / keys / login profiles created.
5. **privilege_escalation** — policy attachments and permission grants.
6. **lateral_movement** — AssumeRole / federation / session-token use.

### 🧭 `baseline_account` (the "hunter")

Baselines an account from scratch when you have no specific lead, working
service-by-service:

1. **caller_identity** (STS) — who/what are we running as?
2. **account_posture** (IAM) — root MFA, root access keys, entity counts.
3. **collect_activity** (EC2 + CloudTrail) — enumerate enabled regions
   (`ec2:DescribeRegions`), then sweep CloudTrail across all of them so a region
   pivot isn't missed (global events land in us-east-1).
4. **service_inventory** — which services are actually in use, derived from
   observed event sources rather than probing every API.
5. **root_activity** — root use (console login high, root changes critical),
   plus `sts:AssumeRoot` (critical) and failed root console logins (high).
6. **source_profile** — external source-IP footprint and recon signals.
7. **endpoint_anomaly** — calls from non-standard API endpoints.
8. **anomaly_profile** — denied/unauthorized-call profile and top actors.

> 📎 References: Elastic Security Labs (AWS STS AssumeRoot) and Datadog Security
> Labs (non-production endpoints; root password-spraying).

### 🦶 `detect_foothold`

Detects how an attacker is maintaining access, IAM-focused, over the us-east-1
global event stream:

1. **caller_identity** (STS) — operating account/principal.
2. **collect_activity** (CloudTrail) — management-event history.
3. **new_principals** — new IAM users/roles created.
4. **credential_implants** — new access keys / login profiles.
5. **privilege_grants** — policy attachments (AdministratorAccess → critical).
6. **trust_and_federation** — role trust-policy edits, `GetFederationToken`.
7. **lambda_backdoor** — IAM writes driven from Lambda (`exec-env/AWS_Lambda`).
8. **identity_center** — SSO config changes / MFA weakening.
9. **control_tampering** — CloudTrail (`StopLogging`/`DeleteTrail`) and
   Organizations trusted-access tampering.

> 📎 Reference: Datadog Security Labs, "Tales from the cloud trenches: the
> attacker doth persist too much."

### 🔧 `investigate_imds_exposure`

Investigates IMDS exposure and theft of EC2 instance-role credentials — the
surface abused by recent AI/agentic campaigns. Multi-region, deterministic
(hard conditions, no scoring):

1. **caller_identity** (STS) — operating account/principal.
2. **imds_posture** (EC2 `DescribeInstances`) — instances allowing IMDSv1
   (`HttpTokens=optional`) or a hop limit ≥ 2 (reachable by containers / SSRF
   even under IMDSv2).
3. **collect_activity** (CloudTrail) — management-event history.
4. **instance_credential_use** — an EC2 instance-role session carries the
   instance ID as its session name, so each call's source IP is compared against
   that instance's own IPs; credentials used from a non-instance IP are flagged
   (NAT-egress caveat noted).
5. **anonymous_access** — unauthenticated (anonymous) requests, a recon pattern
   seen before any credential is used.

> 📎 Sourcing: IMDS posture rules from the AWS EC2 metadata-options docs; the
> off-box-credential and anonymous-recon signals from the ARTEX writeup's
> hunting guidance (the ARTEX article itself contains no IMDS specifics).

### 🛰️ `detect_guardduty_signatures`

Reproduces a set of Amazon GuardDuty finding types whose signal is a field match
in CloudTrail management events. Some are approximations (marked below). No ML,
no baselines, no IOC feed; every rule is a hard condition over fields CloudTrail
already records. Multi-region, deterministic. It does not replace GuardDuty.

| Step | GuardDuty finding type(s) reproduced |
|---|---|
| **cloudtrail_logging_disabled** | `Stealth:IAMUser/CloudTrailLoggingDisabled` — `StopLogging`/`DeleteTrail`/coverage-reducing `UpdateTrail`. |
| **password_policy_weakened** | `Stealth:IAMUser/PasswordPolicyChange` — `Update`/`DeleteAccountPasswordPolicy` (stateless: flags a weak *resulting* policy). |
| **root_credential_usage** | `Policy:IAMUser/RootCredentialUsage` — `userIdentity.type == Root`. |
| **short_term_root_credential_usage** | `Policy:IAMUser/ShortTermRootCredentialUsage` — root via an `ASIA` session key / `sessionContext`. |
| **pentest_user_agent** (+ `_s3`) | `PenTest:IAMUser/{Kali,Parrot,Pentoo}Linux` and `PenTest:S3/*` — `userAgent` substring (approximate). |
| **s3_block_public_access_disabled** | `Policy:S3/{Account,Bucket}BlockPublicAccessDisabled` — `Put*PublicAccessBlock` toggling a block off. |
| **s3_public_access_granted** | `Policy:S3/Bucket{Public,Anonymous}AccessGranted` — public ACL grantee / wildcard policy `Principal` (approximate; no Zelkova). |
| **s3_server_access_logging_disabled** | `Stealth:S3/ServerAccessLoggingDisabled` — `PutBucketLogging` with an empty status. |
| **resource_credential_exfiltration** | `UnauthorizedAccess:IAMUser/{Instance,Resource}CredentialExfiltration.{Inside,Outside}AWS` — a compute-role credential used from a non-AWS IP or another account. |

Each fired finding records the GuardDuty type(s) it reproduces and GuardDuty's
default severity, alongside the driftfix severity (set for IR impact). Honesty
notes, kept faithfully: `password_policy_weakened` is stateless (flags a weak
result, not a diff); `s3_public_access_granted` matches grantees/principals
directly without Zelkova reasoning or Block-Public-Access context; and
`resource_credential_exfiltration` is exact for EC2 instance roles (session name
`i-…`) while ECS-task / Lambda roles are only covered when named in the
`compute_roles` argument, since management-event CloudTrail carries no reliable
compute-identity marker for them.

> 📎 Sourcing: the `eventName`/parameter mappings are verified against the
> current AWS API references for each operation (CloudTrail `UpdateTrail`; IAM
> `UpdateAccountPasswordPolicy`; S3 `PutPublicAccessBlock`/`PutBucketAcl`/
> `PutBucketLogging`/`PutBucketPolicy`) and the CloudTrail `userIdentity`
> reference, plus the GuardDuty finding-type docs for the behaviour each
> reproduces.

### 🖥️ `investigate_ec2_host`

Answers "can we investigate what is happening *on* this EC2 host?". CloudTrail
shows what the API did; this shows whether AWS Systems Manager (SSM) can reach
the box, what SSM already knows about it, and — as a reviewable **plan, never
executed** — the exact command to collect host evidence. Read-only, deterministic.

1. **caller_identity** (STS) — operating account/principal.
2. **discover_ssm** (`ssm:DescribeInstanceInformation`) — which instances are
   SSM-managed and **Online** (reachable now). A requested instance with no agent,
   or not Online, is reported as **out of reach** — no host visibility is implied
   where there is none.
3. **read_inventory** (`ssm:ListInventoryEntries`) — the host application/network
   inventory SSM has **already** collected, read without running anything.
4. **recent_commands** (`ssm:ListCommands`) — prior SSM Run Command history on the
   host (your IR — or an attacker's RCE); prior arbitrary-command runs are flagged.
5. **collection_plan** (derived, **no API call**) — the exact `ssm:SendCommand`
   (read-only shell / PowerShell: processes, network, accounts, SSH keys,
   cron/tasks, services, recent files, logs) a responder would issue.

> **Read-only line:** this tool makes only `Describe`/`List` SSM calls and **never**
> runs a command. `ssm:SendCommand` is a mutating operation the read-only guard
> refuses outright here — the plan is data for a human to review and run. To
> actually execute the fixed read-only collection, use `collect_ec2_host` (next),
> the one opt-in, separately-fenced executor.

### ⚡ `collect_ec2_host`

The one **opt-in executor**: it turns `investigate_ec2_host`'s plan into an actual
collection by issuing `ssm:SendCommand` — the server's only non-read-only AWS
action. It is safe-by-construction:

1. **caller_identity** + **discover_ssm** — the same read-only reachability check
   as above; only **Online SSM-managed** targets are touched, the rest reported and
   skipped.
2. **execute_collection** (`ssm:SendCommand` → `ssm:GetCommandInvocation`) — sends
   the **fixed, read-only** collection command set (`AWS-RunShellScript` /
   `AWS-RunPowerShellScript`: processes, network, accounts, SSH keys, cron/tasks,
   services, recent files, logs), polls each invocation to a terminal status, and
   returns the collected output.

> **How the one exception stays safe:** the read-only guard is **never weakened**.
> `SendCommand` is permitted only inside an explicit, scoped `permit_execution`
> grant opened around the single send call (`readonly_guard.permit_execution`);
> everywhere else it is refused like any mutation. The commands are **fixed in
> code** — never caller-supplied — so this collects host state and changes nothing
> on the box. It requires explicit `instance_ids` (no account-wide run) and
> `confirm=True`, and every `SendCommand`/`GetCommandInvocation` is in the audit
> trail. Collected output (accounts, keys, logs) is **sensitive** and SSM truncates
> stdout to 24,000 chars; route Run Command output to S3/CloudWatch or snapshot the
> EBS volume for a full forensic capture. Design notes:
> [`docs/ssm-host-response.md`](docs/ssm-host-response.md). The extra IAM it needs
> (`ssm:SendCommand`, `ssm:GetCommandInvocation`) is **not** in the read-only policy
> — it lives in a separate [`policies/executor-ssm-collect-policy.json`](policies/executor-ssm-collect-policy.json)
> an operator attaches only when they want the executor.

---

## 📚 Service-playbook library

A **spec-driven** library: one JSON file per AWS service in
[`src/driftfix/specs/`](src/driftfix/specs/), describing the behavioural
scenarios to hunt, the API-action family that defines each, and the containment
steps. The engine (`run_service_playbook`) is generic — it collects CloudTrail
multi-region, filters to the service's event source, and fires each scenario
whose action family appears. Same events in → same findings out.

Each scenario is one of three kinds:

- 🟥 **common** — real-world abuses seen in the wild.
- 🟨 **hypothetical** — plausible abuses of the service's API surface.
- 🟦 **anomaly** — defense-evasion / tampering signals.

Fired findings carry their containment **inline**, so piping the result straight
into `recommend_containment` yields remediation guidance. Scenarios marked
`log_source: data` (e.g. S3 object-level reads) describe data events, which this
engine cannot read (see below); it says so when nothing matches, rather than
implying all-clear.

**Services with a playbook:**

| Service | Scenarios |
|---|---|
| `iam` | privilege escalation · backdoor credentials · trust/federation tampering · MFA weakening · password-policy weakening |
| `s3` | bucket exposure · bulk exfiltration · ransomware tampering · encryption tampering · logging tampering |
| `ec2` | IMDS weakening · security-group opening · resource hijacking · snapshot/AMI sharing · network backdoor · flow-log tampering |
| `bedrock` | LLMjacking invocation · model enumeration · invocation-logging tampering · model-access enablement |
| `cognito` | admin user manipulation · pool/app-client config tampering · rogue IdP injection · self-registration abuse |
| `ses` | bulk outbound abuse · sending-identity verification · sending-controls tampering |
| `lambda` | function code/config backdoor · cross-account/public exposure · trigger wiring |
| `sts` | federation/session token minting · web-identity/SAML assumption · AssumeRoot escalation |
| `kms` | key destruction · key-policy/grant backdoor · bulk decrypt |
| `secretsmanager` | secret exfiltration · resource-policy sharing · secret tampering |
| `rds` | snapshot sharing · public exposure · instance/cluster destruction |
| `dynamodb` | table export/backup exfiltration · recovery tampering |
| `cloudtrail` | trail stopped/deleted · trail config narrowed |
| `guardduty` | detector disabled · finding suppression / IP trust-listing |
| `sns` | external subscription exfiltration · topic-policy opening · *publish abuse (data)* |
| `sqs` | queue-policy opening · queue purge/delete |
| `eks` | cluster-access backdoor · control-plane tampering · compute spin-up |
| `ecs` | malicious task run · service tampering |
| `ecr` | image poisoning · repo/registry exposure · image destruction |
| `efs` | file-system exposure · replication exfiltration · destruction |
| `route53` | DNS record tampering · hosted-zone tampering |
| `cloudformation` | stack deployment · StackSet org-wide fan-out · stack destruction |
| `ssm` | remote command/session (RCE) · Parameter Store exfiltration · document tampering |
| `organizations` | SCP tampering · delegated-admin abuse · account manipulation |
| `config` | recorder disabled · rule/scope tampering |
| `glue` | ETL job backdoor · dev-endpoint abuse · connection-credential access |
| `athena` | query exfiltration · workgroup output-location tampering |
| `redshift` | snapshot sharing · public exposure · cluster IAM-role attach |
| `sagemaker` | notebook abuse · training/processing job abuse |
| `apigateway` | API backdoor/proxy · stage/method auth weakening |
| `cloudfront` | distribution tampering · distribution removal |
| `elb` | exposure/routing change · logging/target tampering |
| `backup` | recovery-point destruction · immutability (vault-lock) weakening |
| `acm` | certificate private-key export · certificate tampering |
| `datasync` | exfiltration via transfer task (attacker-controlled destination) |
| `emr` | cluster-launch abuse (cryptomining) · step code execution |
| `connect` | toll fraud (outbound/number claim) · rogue agent/profile |
| `pcs` | HPC cluster / node-group abuse (cryptomining) |
| `rekognition` | face-collection abuse · stream-processor surveillance |
| `rdsdata` | *SQL via the Aurora Data API (data)* |
| `agentcore` | agent-runtime/gateway backdoor (PassRole code exec) · *invocation abuse (data)* |
| `bedrockmantle` | *LLMjacking via the Mantle endpoint (data; missed by `bedrock.amazonaws.com` detections)* |

> **Where this is heading:** [`ARCHITECTURE.md`](ARCHITECTURE.md) lays out the
> target design (only `driftfix` exists today) — a three-server family behind one thin orchestrator that
> correlates their findings into a single incident timeline:
> **`driftfix`** (this CloudTrail management-event engine) ·
> **`driftfix-extended`** (planned: the logs you must enable — data events + CloudWatch,
> via Athena / CloudWatch Logs Insights / local files) ·
> **`driftfix-detection`** (planned: behavioural & stateful detection, GuardDuty & beyond).

**Adding a service** is just data: drop `<service>.json` in the specs directory
following [`SCHEMA.md`](src/driftfix/specs/SCHEMA.md). It's validated on load,
and the test suite checks every shipped spec against the schema.

---

## 🔦 Logging coverage — `assess_logging_coverage`

A quiet result only means something if the relevant logs are on. This step
enumerates the account's logging posture with read-only calls — CloudTrail
trails, their logging status and event selectors (management vs data events,
read/write type, multi-region), and AWS Config recorder status — then derives,
per scenario, whether it is **readable** (and with what retention caveat) or
**blind**:

- A **management-event** scenario is always readable within the last 90 days:
  CloudTrail [event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html),
  which `LookupEvents` reads, is on by default and independent of any trail. Trail
  posture is surfaced as a **retention caveat** — what is kept beyond 90 days (no
  management trail → nothing retained past the window; write-only → read-type
  events only within the window; single-region → only the home Region beyond it).
- A **data-event** scenario (`log_source: data`, e.g. S3 object reads) is **blind
  to this engine**: `LookupEvents` returns management events only. The reason says
  whether the data is at least being recorded (data events enabled → the
  `-extended` Athena path could read it) or not logged at all.

`run_service_playbook` runs this first (unless `check_coverage=false`) and labels
findings accordingly, so a BLIND scenario with no hits is never mistaken for
all-clear. The derivation is deterministic given the discovered posture.

> **Engine scope — management events only.** The current engine reads CloudTrail
> via `LookupEvents`, which returns **management events only**. CloudTrail *data
> events* (S3 object, RDS Data API, SNS publish, …) are never returned by
> `LookupEvents` — enabled or not — and EKS `audit`/`authenticator`/`controllerManager`
> logs live in CloudWatch Logs, not CloudTrail. So `log_source: data` scenarios
> are catalogued here with full containment guidance, but *reading* them (and the
> EKS in-cluster logs) requires a separate **data-event backend** that queries the
> trail's S3 destination / CloudWatch. Coverage says exactly this per scenario
> rather than implying a false all-clear.

## 🛡️ Containment operator — `recommend_containment`

Turns a scenario's evidence bundle into recommended containment steps —
**advisory only**. It makes no AWS calls and executes nothing; the server never
mutates an account. For each non-info finding **that has mapped actions** it
emits an ordered set of actions, each with:

- the exact **AWS CLI** a responder would run,
- whether the action is **reversible**, and
- a **caution** where one applies.

The mapping is deterministic, and recommendations prefer the least-destructive
effective option (e.g. deactivate a key rather than delete it) and preserve
evidence. Known identifiers (access key, instance, account) are filled into the
CLI; unknown ones are left as explicit `<PLACEHOLDER>`s.

Not every finding has actions. `investigate_ec2_host`, `assess_logging_coverage`
and some analytic findings (for example source-IP, endpoint and denied-call
profiles) produce no containment steps, so an empty result does not mean nothing
needs doing. When a finding lists several instances, only the first instance ID
is filled into the CLI.

---

## ⚠️ Limits (read before trusting a quiet result)

- **Management events only.** Data events are never read.
- **Bounded collection, newest first.** Each region's `LookupEvents` query stops
  at about 1,000 events (20 pages of 50). The multi-region tools also share a cap
  of 2,000 events. `us-east-1` is **always swept first** (global IAM/STS events
  surface there), and when a bound stops the sweep — the budget is hit and later
  regions go unqueried, or a region's pagination caps out — the engine adds a
  **MEDIUM truncation finding** naming what was skipped, and records per-region
  coverage stats, so a partial sample is never read as all-clear. Narrow with
  `regions` or a shorter `lookback_days` and re-run to cover the rest.
- **Single-region tools.** `investigate_compromised_credential` now sweeps every
  enabled region (us-east-1 first) by default; pass `regions` to scope it.
  `detect_foothold` still queries one region (default `us-east-1`).
- **90 days** is the most `LookupEvents` can return. Reaching past the 90-day
  window and the 2,000-event cap — via an opt-in Athena / CloudTrail Lake query
  backend — is scoped in [`docs/query-backend-design.md`](docs/query-backend-design.md)
  (proposed, not built).
- **SSM results are partial on large hosts.** Inventory and command history read
  the first page only, for at most 50 hosts; collection plans cover at most 25.
- **Check `errors`.** A step that fails (for example on a missing permission) is
  recorded there and the run continues.

---

## 🔑 AWS permissions

Attach the least-privilege policy in [`policies/`](policies/README.md). Every
permission is read-only and documented per scenario.

## 📦 Install

Requires Python 3.10 or newer. From a clone of this repository:

```bash
pip install -e .
```

## ▶️ Run

```bash
driftfix
```

The server speaks MCP over stdio. Example client config:

```json
{
  "mcpServers": {
    "aws-ir": {
      "command": "driftfix",
      "env": { "AWS_PROFILE": "ir-readonly", "AWS_REGION": "us-east-1" }
    }
  }
}
```

---

## 💬 Tool usage examples

Each block is the `arguments` object of an MCP tool call. All values are
placeholders. Other optional arguments: `profile` on every tool that calls
AWS; `region`, `regions` and `lookback_days` where the tool accepts them.

#### `investigate_compromised_credential`

```json
{ "access_key_id": "AKIAIOSFODNN7EXAMPLE", "lookback_days": 30, "region": "us-east-1" }
```

#### `baseline_account`

```json
{ "lookback_days": 7, "regions": ["us-east-1", "eu-west-1"] }
```

#### `detect_foothold`

```json
{ "lookback_days": 30 }
```

#### `investigate_imds_exposure`

```json
{ "regions": ["us-east-1"] }
```

#### `detect_guardduty_signatures`

```json
{ "lookback_days": 14, "compute_roles": ["my-ecs-task-role"] }
```

#### `investigate_ec2_host`

```json
{ "instance_ids": ["i-0123456789abcdef0"], "regions": ["us-east-1"] }
```

#### `collect_ec2_host`

```json
{ "instance_ids": ["i-0123456789abcdef0"], "confirm": true, "regions": ["us-east-1"] }
```

#### `list_service_playbooks`

```json
{}
```

#### `run_service_playbook`

```json
{ "service": "iam", "lookback_days": 14, "regions": ["us-east-1"] }
```

#### `assess_logging_coverage`

```json
{ "region": "us-east-1" }
```

#### `recommend_containment`

Pass the whole bundle another tool returned as `evidence`. A trimmed one:

```json
{
  "evidence": {
    "scenario": "compromised_credential",
    "subject": { "access_key_id": "AKIAIOSFODNN7EXAMPLE", "username": "example-user" },
    "findings": [
      { "step": "persistence_check", "severity": "high", "title": "example", "evidence": [] }
    ]
  }
}
```

---

## 🧪 Development

```bash
pip install -e ".[dev]"
pytest
```

Tests are **hermetic** — no AWS credentials or network required.

---

## 🗂️ Repository layout

```
src/driftfix/
├── server.py            # MCP tools (thin wrappers over scenarios)
├── readonly_guard.py    # the read-only enforcement core
├── aws_client.py        # guarded boto3 session
├── runner.py            # deterministic playbook runner
├── cloudtrail.py        # LookupEvents, region sweep, event parsing
├── signals.py           # shared behavioural API-action matchers
├── evidence.py          # findings / timeline / audit-trail bundle
├── containment.py       # advisory containment operator
├── coverage.py          # logging-posture discovery + covered/blind derivation
├── spec.py              # service-playbook spec loader + validator
├── scenarios/           # hand-built scenarios + the generic playbook runner
└── specs/               # per-service playbook data (+ SCHEMA.md)
policies/                # least-privilege IAM policy + docs
docs/                    # design notes (SSM host response; query-backend scoping)
validation/              # hermetic replay suite: samples + expected findings
tests/                   # hermetic, fake-client tests
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
Copyright 2026 The driftfix authors.
