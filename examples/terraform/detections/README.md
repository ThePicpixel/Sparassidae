# Mocker behaviour detections (Terraform example)

Detection rules for the attacker behaviour in
[Mocker](https://github.com/ThePicpixel/Mocker)'s campaigns: one rule per
ATT&CK technique that can be told apart from Mocker's benign traffic, plus
EQL sequence rules for whole campaigns.

The rules read Mocker's **native** fields (`eventName`, `userIdentity.*`,
`requestParameters.*`, `sourceIPAddress`, `verb`, `objectRef.*`,
`requestObject.*`, `id.orig_h`, `id.resp_h`, `orig_bytes`…). They never look
at `mocker.*` or at the attacker's IPs or account: they detect what the
attacker *does*, so they work whether or not the CTI example
(`../cti`) is applied, and would work on real logs of the same shape.
Rules that use CTI hits live in the CTI example.

| File | What |
|---|---|
| `variables.tf` | Lab-specific values (your ranges, accounts, bucket and role patterns) |
| `rules_cloudtrail.tf` | AWS CloudTrail technique rules |
| `rules_k8s.tf` | Kubernetes audit technique rules |
| `rules_network.tf` | Network flow technique rules |
| `rules_campaigns.tf` | One EQL sequence rule per campaign |
| `schema.tf` | Empty `fluentd-schema-mocker-detections` index mapping the fields the EQL / ES\|QL rules use |
| `test/coverage.sh` | Injects every campaign and scores the rules |
| `test/schema-check.sh` | Runs every EQL / ES\|QL rule against benign-only data |

## Apply

Same flow as the CTI example, from this directory:

```sh
cp ../../../out/terraform/provider.tf ../../../out/terraform/secrets.auto.tfvars .
tofu init && tofu apply        # or terraform
```

The copied files hold secrets and are git-ignored, as are `.terraform/`, the
lock file and state.

## Why an empty index

EQL and ES|QL refuse to run when a field they reference isn't mapped in any
index they search ("Unknown column"). Mocker's benign traffic never sends
fields such as `requestParameters.roleArn` or `requestObject.spec.hostPID`,
so on a fresh lab, before the first campaign, most EQL and ES|QL rules
would fail on every run. `schema.tf` creates an empty
`fluentd-schema-mocker-detections` index that maps those fields with the
types dynamic mapping gives real events, so the rules run from the start
and no type conflict appears later. If you add a rule that uses a new
field, add the field there too. `test/schema-check.sh` copies one benign
event per source into throwaway indices and runs every EQL and ES|QL rule
against them and the schema index:

```sh
ES_PASSWORD="$PASS" test/schema-check.sh https://localhost:9200 https://localhost:5601 ../../../certs/ca/ca.crt elastic
```

## Variables

Defaults match Mocker's `org.yaml`. Override them in a `*.auto.tfvars` file
(git-ignored) to match your own estate.

| Variable | Default | Used by |
|---|---|---|
| `internal_cidrs` | `["10.42.0.0/16"]` | "from an unexpected IP" rules, outbound flow rules |
| `corporate_egress_ips` | `["203.0.113.5"]` | "from an unexpected IP" rules |
| `saas_ips` | Mocker's three SaaS IPs | outbound flow rules |
| `aws_account_ids` | `["111122223333"]` | bucket shared outside the organisation |
| `org_bucket_patterns` | `["example-corp-*"]` | upload to a bucket outside the organisation |
| `privileged_role_patterns` | `["*admin*"]` | IAM user assumes a privileged role |
| `miner_image_patterns` | `xmrig`, `minerd`, `cpuminer`, `nicehash` | pod created with a cryptominer image |
| `large_flow_bytes` | `50000000` | large outbound transfer |

## Technique rules

All run every 5 minutes over the last 65 minutes and carry the tags `Mocker`
and `terraform`. "Benign" is what Mocker's background traffic does:
CloudTrail `ListBucket`, `GetObject`, `AssumeRole` (no role ARN),
`DescribeInstances` and `ListUsers` by IAM users from the corporate egress
IP; Kubernetes service-account calls from internal IPs with no request body;
small flows from internal hosts to the SaaS IPs.

### CloudTrail

| Rule | ATT&CK | Type | Signal | Why benign traffic doesn't match |
|---|---|---|---|---|
| CloudTrail logging stopped or deleted | T1562.008 | query | `StopLogging`, `DeleteTrail`, `UpdateTrail` | never called |
| GuardDuty detector disabled or deleted | T1562.001 | query | `UpdateDetector` with `enable: false`, `DeleteDetector` | never called |
| S3 bucket shared outside the organisation | T1537 | query | `PutBucketAcl` granting to a principal not in `aws_account_ids`, or to AllUsers / AuthenticatedUsers | never called |
| IAM access key created | T1098.001 | query | `CreateAccessKey` | never called |
| IAM access key of another user deleted | T1531 | ES\|QL | `DeleteAccessKey` where the target user isn't the caller | never called |
| IAM user grants itself an inline policy | T1548.005 | ES\|QL | `PutUserPolicy` where the target user is the caller | never called |
| Lambda function code replaced | T1525 | query | `UpdateFunctionCode*` | never called |
| CodeBuild project source changed | T1195.002 | query | `UpdateProject` with a `source.location` | never called |
| S3 objects re-encrypted with a customer key | T1486 | query | `CopyObject` with SSE-C headers | never called |
| S3 object rewritten then deleted | T1485 | EQL sequence | same user, bucket and key: `CopyObject`, then `DeleteObject(s)` within 30 min | no copies or deletes |
| CloudTrail log file deleted from S3 | T1070.004 | query | `DeleteObject(s)` of a key under `AWSLogs/*/CloudTrail/` | no deletes |
| S3 object versions listed then downloaded | T1530 | EQL sequence | same user and bucket: `ListObjectVersions`, then `GetObject` within 10 min | `GetObject` happens, `ListObjectVersions` never does |
| IAM user assumes a privileged role | T1528 | query | `AssumeRole` by an IAM user on a role matching `privileged_role_patterns` | benign `AssumeRole` names no role |
| EC2 instance credentials used from outside | T1552.005 | ES\|QL | instance-role session (`assumed-role/*/i-*`) calling from an IP outside `internal_cidrs` and `corporate_egress_ips` | no instance-role sessions |
| GetCallerIdentity from an unexpected IP | T1078.004 | ES\|QL | `GetCallerIdentity` from an IP outside `internal_cidrs` and `corporate_egress_ips` | never called; all benign calls come from the egress IP |
| Upload to a bucket outside the organisation | T1567.002 | query | `PutObject` to a bucket not matching `org_bucket_patterns` | no uploads |

### Kubernetes audit

| Rule | ATT&CK | Type | Signal | Why benign traffic doesn't match |
|---|---|---|---|---|
| Pod created with host namespaces or privileged | T1610 | query | pod `create` with `hostPID`, `hostNetwork`, `hostIPC` or a privileged container | benign audit events carry no request body |
| Pod created with a cryptominer image | T1496 | query | pod `create` with an image matching `miner_image_patterns` | as above |

### Network flows

| Rule | ATT&CK | Type | Signal | Why benign traffic doesn't match |
|---|---|---|---|---|
| Large outbound transfer to an unknown address | T1041 | ES\|QL | internal source, destination outside `internal_cidrs` and `saas_ips`, `orig_bytes` ≥ `large_flow_bytes` | benign flows go to the SaaS IPs and stay under 20 kB |
| Inbound connection from an external address | T1190 | ES\|QL | source outside `internal_cidrs` and `corporate_egress_ips`, destination internal | benign flows are all outbound |
| Connection to the cloud instance metadata service | T1552.005 | query | destination `169.254.169.254` (low severity) | no IMDS traffic |

Notes:

- The container CPU limit isn't used for cryptomining: Mocker sends it as a
  string (`"8"`), mapped as text, so it can't be compared as a number.
- Two rules use ES|QL because EQL can't compare two fields
  (`requestParameters.userName` vs `userIdentity.userName`), and two because
  the IP-range check needs `TO_IP` + `CIDR_MATCH`: Mocker's IP fields are
  dynamically mapped as text, not `ip`. A `sourceIPAddress` that is an AWS
  service hostname (`ec2.amazonaws.com`) is skipped, not matched.
- "IAM user assumes a privileged role" fires on both T1528 (EKS admin role)
  and T1548.005 (account admin role) events: both campaigns assume an admin
  role.
- T1580 (discovery: `DescribeInstances`, `ListBuckets`, `DescribeCluster`)
  and T1619 (`ListObjectsV2`) look like benign traffic on their own. They
  only show up inside the campaign sequences, in "EC2 instance credentials
  used from outside" (T1619 runs on stolen instance credentials) or, with the
  CTI example, in the CTI rules.

## Campaign rules

One EQL sequence rule per campaign, named `Mocker campaign - <campaign>`,
severity critical, tags `Mocker`, `terraform`, `campaign`. Each step reuses
a technique rule's signal; steps that look like benign traffic on their own
(GetCallerIdentity, discovery calls) are left out. All nine campaigns are
covered.

| Campaign | Steps | Joined on |
|---|---|---|
| iam-key-k8s-pivot-exfil | privileged `AssumeRole` → pod with `hostPID` → flow ≥ `large_flow_bytes` | attacker IP: `sourceIPAddress` → `sourceIPs` → `id.resp_h` |
| logging-disabled-exfil | `StopLogging`/`DeleteTrail` → `PutBucketAcl` | user |
| post-incident-cleanup | `DeleteAccessKey` → delete of a CloudTrail log file | user |
| s3-ransomware | `ListObjectVersions` → SSE-C `CopyObject` → `DeleteObject` | user and bucket |
| iam-privesc-chain | `PutUserPolicy` → privileged `AssumeRole` → `CreateAccessKey` → `PutBucketAcl` | user |
| imds-ssrf-privesc | flow to `169.254.169.254` → call with an EC2 instance-role session | not joined (time order only) |
| eks-cryptojacking | miner pod → GuardDuty `UpdateDetector`/`DeleteDetector` | attacker IP: `sourceIPs` → `sourceIPAddress` |
| cicd-supply-chain | CodeBuild source change → privileged `AssumeRole` → pod with `hostPID` | not joined (time order only) |
| lambda-backdoor-persistence | `CreateAccessKey` → `UpdateFunctionCode*` → `PutObject` to a bucket outside `org_bucket_patterns` | attacker IP (`sourceIPAddress`) |

Notes:

- A sequence can join a different field per step (`[a] by f1 [b] by f2`),
  which is how three chains cross CloudTrail, Kubernetes audit and flows on
  the attacker's address.
- Two chains have no common field between their steps and are ordered in
  time only. In imds-ssrf-privesc, flows know the host IP and CloudTrail
  knows the instance ID. In cicd-supply-chain, Mocker switches identity and
  address after the CodeBuild step. Such a rule can pair steps from two
  unrelated incidents that fall in the same window.
- iam-key-k8s-pivot-exfil's steps are a subset of cicd-supply-chain's, so a
  cicd-supply-chain injection also raises the iam-key-k8s-pivot-exfil alert.
  That is expected: the pivot really happened in both.
- EQL rejects fields that no index maps, so the pod step checks `hostPID`
  only (the one host-namespace flag Mocker sends); the KQL technique rule
  also checks `hostNetwork`, `hostIPC` and privileged containers.

## Coverage test

`test/coverage.sh` injects Mocker campaigns into the running lab and scores
the rules against Mocker's own ground truth: every attack event carries
`mocker.attack_id`, and every alert points at its source events
(`kibana.alert.ancestors`). The rules never read `mocker.*`; only the test
does.

```sh
# Mocker running (mocker start --org org.yaml --fluentd-url http://localhost:9880),
# both examples applied, attacker IPs seeded with ./deploy.sh cti-seed.
ES_PASSWORD="$PASS" test/coverage.sh https://localhost:9200 ../../../certs/ca/ca.crt elastic \
  --mocker "$(command -v mocker)" --speed 10 --benign-minutes 30
```

It checks, against `test/expected.json`:

- **Techniques:** each technique injected has an alert from its rule(s) on
  one of its events. T1580 has no standalone rule.
- **Campaigns:** each campaign rule fires once per injected campaign that
  lists it (cicd-supply-chain also lists iam-key-k8s-pivot-exfil).
- **CTI rules:** each fires at least once. Optional: the high-confidence
  rule (never on YETI data) and the new-terms rule (only the first time a
  user/IP pair is seen in 7 days, so usually not on a re-run).
- **False positives:** no alert whose source events lack `mocker.attack_id`,
  during the injection run and during `--benign-minutes` of benign-only
  traffic.

It exits 0 only if all of these hold. A full run takes about 15 minutes plus
the benign period (rules run every 5 minutes; the script waits until the
alert count has been stable for 6 minutes). Options: `--campaigns a,b` for a
subset, `--no-cti` without the CTI example, `--control-port` if Mocker's
control API isn't on 8791.
