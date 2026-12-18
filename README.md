# AWSProbe

Evidence-driven scanner for AWS misconfigurations that carry a real security
impact. You give it an AWS address, or a list of them.

```
python awsprobe.py https://example-bucket.s3.amazonaws.com
python awsprobe.py -l targets.txt -o ./report   # writes ./report/report.html
```

---

## Install

Python 3.8+ and one dependency.

```bash
pip install -r requirements.txt   # requests (required), rich (optional)
python awsprobe.py --help
```

`rich` only styles the console output; without it the tool prints plain text.
There is no `boto3` dependency — SigV4 request signing is implemented against
the standard library, so credentialed probes work with nothing else installed.

---

## Usage

```
python awsprobe.py [addresses...] [options]
```

**Targets**
```
-t, --target ADDRESS     an AWS address (repeatable)
-l, --list FILE          one address per line (# starts a comment)
    --key OBJECT_KEY     object key to test read access against, for buckets
                         that deny listing (repeatable)
```

**Probe depth**
```
--max-keys N             object keys per listing (default 100)
--sample-objects N       objects to attempt to read per bucket (default 5)
--fetch-samples          read sampled object content and scan it for secrets
--test-write             intrusive: real PUT, read-back verification, cleanup
--authorized             required alongside --test-write
```

**Credentialed account assessment**
```
--assess-account         assess the whole account the credentials belong to
--regions LIST           comma-separated regions (default: every opted-in region)
--all-regions            do not cap the discovered region list
--max-resources N        per service and region, how many resources get an
                         individual follow-up API call (default 60)
```

**Request-forgery probe**
```
--ssrf-url URL           a URL containing the marker FUZZ where a server-side
                         fetch happens, e.g. 'https://app/preview?url=FUZZ'.
                         Substitutes instance-metadata endpoints in seven
                         address representations to test whether the forgery
                         yields AWS credentials. Requires --authorized
```

**Credentials (optional)**
```
--profile NAME           sign probes with this AWS profile
--no-env-credentials     ignore AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
```

**Network**
```
--threads N              targets in parallel (default 8)
--timeout SEC            per-request timeout (default 12)
--retries N              retries for throttling / transport errors (default 2)
--rate-limit RPS         max requests per second per host (default 12)
--proxy URL              e.g. http://127.0.0.1:8080 to route through Burp
--insecure               skip TLS verification
```

**Output**
```
--html FILE              write the self-contained HTML report to this file
-o, --output-dir DIR     write report.html into this directory
--include-probable       also report PROBABLE findings (default: CONFIRMED only)
--no-coverage            omit the coverage table from console output
-q, --quiet              suppress console findings
--fail-on SEVERITY       minimum severity that sets exit code 1 (default LOW)
```

Exit codes: `0` nothing reached the threshold, `1` something did, `2` usage error.
This makes it usable as a CI gate:

```bash
python awsprobe.py -l assets.txt --fail-on HIGH -q --html report.html || exit 1
```

### Credentialed mode

Supplying credentials adds one thing the anonymous checks cannot see: a bucket
that denies anonymous access but accepts any signed request. That is the
`AuthenticatedUsers` grant — frequently mistaken for a private bucket, because
every anonymous check fails, while in reality anyone who can open a free AWS
account can read the data.

```bash
AWS_PROFILE=... python awsprobe.py -l targets.txt --profile pentest
```

The finding is rated CONFIRMED only when the bucket ACL corroborates the
`AuthenticatedUsers` grant. Otherwise it is PROBABLE, and the report states the
scanning identity so a reviewer can rule out the case where the scanning
account simply owns the bucket.

---
## What it checks

### Amazon S3
| Check | Reported as |
|---|---|
| Anonymous object listing (`s3:ListBucket`) | `S3-PUBLIC-LIST` |
| Anonymous object download (`s3:GetObject`) | `S3-PUBLIC-READ` |
| Anonymous object write, proven by a real PUT | `S3-PUBLIC-WRITE` |
| ACL grants WRITE / WRITE_ACP / FULL_CONTROL to a public group | `S3-ACL-WRITABLE` |
| ACL readable anonymously | `S3-ACL-READABLE` |
| Bucket policy readable anonymously | `S3-POLICY-READABLE` |
| Object version history enumerable (recovers deleted objects) | `S3-PUBLIC-VERSIONS` |
| In-flight multipart uploads enumerable | `S3-PUBLIC-MULTIPART` |
| Bucket configuration APIs readable anonymously | `S3-CONFIG-DISCLOSURE` |
| Readable by any authenticated AWS principal, but not anonymously | `S3-AUTHENTICATED-USERS-READ` |
| Dangling hostname pointing at an unclaimed bucket | `S3-TAKEOVER` |

### Edge and serverless
| Check | Reported as |
|---|---|
| Hostname on CloudFront with no distribution claiming it | `CLOUDFRONT-DANGLING-ALIAS` |
| Origin-identifying headers forwarded to clients | `CLOUDFRONT-ORIGIN-DISCLOSURE` |
| Lambda function URL invokable unauthenticated (`AuthType: NONE`) | `LAMBDA-URL-PUBLIC` |
| CORS reflects arbitrary origins while allowing credentials | `CORS-CREDENTIALED-REFLECTION` |
| Wildcard CORS origin combined with credentials | `CORS-WILDCARD-WITH-CREDENTIALS` |

### Managed data stores
| Check | Reported as |
|---|---|
| MySQL, PostgreSQL, Redis, Memcached, OpenSearch etc. reachable from the internet | `DATASTORE-PUBLICLY-REACHABLE` |
| The same, answering commands with no authentication at all | `DATASTORE-PUBLIC-NOAUTH` |

### Cognito and request forgery — still unauthenticated, high impact
| Check | Reported as |
|---|---|
| Identity pool hands real AWS credentials to anonymous callers | `COGNITO-UNAUTH-CREDENTIALS` |
| SSRF reaches instance metadata and yields live instance-role credentials | `SSRF-IMDS-CREDENTIAL-THEFT` |
| SSRF reaches instance metadata but no credentials were returned | `SSRF-IMDS-REACHABLE` |

A Cognito identity pool id is not a secret — it ships inside every mobile app
binary and web bundle that uses the pool — so it is a legitimate scanner input.
Where unauthenticated identities are enabled, two unsigned API calls produce
working AWS credentials, and the tool proves they are live with
`sts:GetCallerIdentity` before reporting anything.

---

## Credentialed account assessment

Everything above works from outside with no AWS credentials. Supply credentials
and add `--assess-account` and the tool assesses the account itself — which is
where the majority of real AWS misconfigurations live.

```bash
awsprobe --assess-account --profile pentest -o ./report
awsprobe --assess-account --profile pentest --regions eu-west-1,us-east-1
```

Global checks run once; every other check runs in each region the account has
opted into, concurrently, because a misconfiguration in an unused region is not
less exploitable than one in the primary region — it is more so, since nobody
is watching it.

### IAM privilege escalation

The centrepiece. The engine carries the publicly documented escalation paths —
direct manipulation of other principals, policy rewriting and rollback,
`iam:PassRole` into EC2, Lambda, CloudFormation, Glue, CodeBuild, SageMaker and
Data Pipeline, hijacking existing compute through `lambda:UpdateFunctionCode`,
`glue:UpdateDevEndpoint`, `cloudformation:UpdateStack`, `ssm:SendCommand`,
`ssm:StartSession` and EC2 Instance Connect, and trust-policy rewriting — and
reports each one that the scanning identity can actually complete.

**The oracle is AWS itself.** `iam:SimulatePrincipalPolicy` evaluates each
required action through the real policy engine, which already accounts for
service control policies, permission boundaries, session policies and explicit
denies. An edge is CONFIRMED only when every action it needs comes back
`allowed`. When simulation is not permitted, the engine falls back to reading
the principal's own policy documents and drops the finding to PROBABLE — that
view cannot see an SCP or boundary that would block the path in practice, and
saying so is more useful than pretending otherwise.

A principal that already holds `Action: "*"` is reported as an administrator
rather than as escalating; `iam:*` is *not* treated that way, because it is a
path to administrator rather than administrator itself.

| Check | Reported as |
|---|---|
| Any of the known escalation paths available to the scanning identity | `IAM-PRIVESC-<PATH>` |
| Root has no MFA, has access keys, or was recently used | `IAM-ROOT-ACCOUNT-EXPOSURE` |
| Console users without MFA | `IAM-CONSOLE-USERS-WITHOUT-MFA` |
| Access keys stale beyond 90 days, or never used | `IAM-STALE-ACCESS-KEYS` |
| No password policy / weaker than baseline | `IAM-NO-PASSWORD-POLICY`, `IAM-WEAK-PASSWORD-POLICY` |
| Role assumable by `Principal: "*"` | `IAM-ROLE-TRUSTS-EVERYONE` |
| Cross-account role trust with no `sts:ExternalId` | `IAM-CROSS-ACCOUNT-ROLE-NO-EXTERNAL-ID` |
| Customer-managed policy granting `Action:*` on `Resource:*` | `IAM-WILDCARD-ADMIN-POLICY` |

### Compute, data and build services

| Check | Reported as |
|---|---|
| Instances accepting IMDSv1 — the reason an app SSRF becomes credential theft | `EC2-IMDSV1-ENABLED` |
| Credential material in EC2 user data | `EC2-USERDATA-SECRETS` |
| EBS snapshots or AMIs shared with every AWS account | `EC2-PUBLIC-SNAPSHOT-OR-AMI` |
| Security group opening all ports to `0.0.0.0/0` | `EC2-SG-ALL-PORTS-OPEN` |
| Security group opening SSH/RDP/database/Docker/Elasticsearch to the internet | `EC2-SG-SENSITIVE-PORT-OPEN` |
| RDS instance marked publicly accessible | `RDS-PUBLICLY-ACCESSIBLE` |
| RDS snapshot shared with every AWS account | `RDS-PUBLIC-SNAPSHOT` |
| RDS storage unencrypted / automated backups disabled | `RDS-STORAGE-NOT-ENCRYPTED`, `RDS-BACKUPS-DISABLED` |
| Secrets in Lambda environment variables | `LAMBDA-ENV-SECRETS` |
| Lambda resource policy allowing `Principal: "*"` | `LAMBDA-PUBLIC-RESOURCE-POLICY` |
| ECR repository readable by any principal | `ECR-PUBLIC-REPOSITORY-POLICY` |
| ECR without scan-on-push or with mutable tags | `ECR-WEAK-IMAGE-CONTROLS` |
| Plaintext secrets in CodeBuild project variables | `CODEBUILD-PLAINTEXT-SECRETS` |
| CodeBuild webhook filter pattern missing `^`/`$` anchors | `CODEBUILD-UNANCHORED-WEBHOOK-FILTER` |
| Credential-named SSM parameters stored as `String` | `SSM-PLAINTEXT-SECRET-PARAMETER` |
| Secrets Manager secret with a wildcard resource policy | `SECRETSMANAGER-PUBLIC-POLICY` |


### Governance and detection

| Check | Reported as |
|---|---|
| No CloudTrail trail configured | `CLOUDTRAIL-NOT-CONFIGURED` |
| Trail not multi-region, unvalidated, unencrypted, or stopped | `CLOUDTRAIL-WEAK-CONFIGURATION` |
| GuardDuty not enabled in a region | `GUARDDUTY-NOT-ENABLED` |
| KMS key policy allowing `Principal: "*"` | `KMS-KEY-POLICY-WILDCARD-PRINCIPAL` |
| Customer-managed keys without automatic rotation | `KMS-KEY-ROTATION-DISABLED` |
| SNS topic or SQS queue open to any principal | `MESSAGING-PUBLIC-RESOURCE-POLICY` |
| Account-level S3 Block Public Access incomplete | `S3-ACCOUNT-PUBLIC-ACCESS-BLOCK-OFF` |

Detection controls are treated as security findings rather than compliance
items, because their absence is what turns a contained incident into an
undetected one. An account with no CloudTrail cannot answer the only question
that matters after a credential leak: what did the attacker do.

**Permission gaps are never recorded as passes.** When an API call comes back
`AccessDenied`, the probe is recorded as `inconclusive`, never as
`not-vulnerable`. A scanner that silently converts "I could not look" into
"this is fine" is worse than no scanner.

No AWS credentials are needed for anything in this section except the account
assessment itself. Nothing here writes: every credentialed check is a
`Describe`, `List` or `Get`, and secret *values* are never retrieved — only the
metadata that proves the exposure.

---

## Design notes and references

Check selection and methodology draw on published AWS security research and on
the public vulnerable-by-design AWS ranges, which is where the credentialed
checks come from:

- [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable) — the catalogue
  of IAM privilege-escalation paths the engine detects.
- [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) — scenario
  coverage: IMDS credential theft through SSRF and reverse proxies, secrets in
  EC2 user data and Lambda environment variables, CodeBuild secrets, RDS
  snapshot exposure, Cognito identity-pool abuse, `PassRole` into Lambda and
  EC2, policy rollback.
- [sadcloud](https://github.com/nccgroup/sadcloud) and
  [TerraGoat](https://github.com/bridgecrewio/terragoat) — the service posture
  matrix: security groups, IMDSv1, EBS/RDS encryption and public snapshots, ECR
  controls, KMS rotation, CloudTrail, SNS/SQS resource policies.
- [AWSGoat](https://github.com/ine-labs/AWSGoat) — the Cognito, Lambda, ECR and
  API Gateway attack paths.
- [S3Scanner](https://github.com/sa7mon/S3Scanner) — the permission matrix
  across the `AllUsers` and `AuthenticatedUsers` groups, and the distinction
  between ACL permissions and effective object access.
- [PMapper](https://github.com/nccgroup/PMapper) — the principle that exposure
  must be evaluated against what a principal can actually reach rather than
  against configuration read in isolation. This tool applies it through
  `iam:SimulatePrincipalPolicy` rather than a local graph, so SCPs and
  permission boundaries are included in the answer.
- [HackTricks AWS](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/index.html)
  and the [secwiki.cloud assessment guide](https://www.secwiki.cloud/aws/assessment-guide/)
  — service coverage and enumeration technique.
