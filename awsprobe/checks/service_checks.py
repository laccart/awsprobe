"""Credentialed misconfiguration checks for compute, data and build services.

These cover the conditions that the public AWS attack ranges are built around:
an instance that still answers IMDSv1 (the reason an application SSRF becomes
an AWS credential theft), secrets pasted into EC2 user data, Lambda environment
variables and CodeBuild project settings, EBS snapshots and AMIs shared with
the whole world, a database reachable from the internet, and a container
registry anyone can pull from.

Every check reports what an attacker gains, not merely that a setting differs
from a benchmark. A finding that cannot be tied to an attacker action is not
worth a reader's attention.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from ..aws_api import AwsApi, as_list, policy_documents_are_wildcard, unwrap, url_path_quote
from ..data import sensitive
from ..findings import Confidence, Finding, Severity
from .base import CheckContext, Outcome, TargetReport

REFS_EC2 = [
    "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html",
    "https://github.com/RhinoSecurityLabs/cloudgoat",
]

# Ports whose exposure to the whole internet is a finding. 80/443 are omitted
# deliberately: a public web port is usually the point of the workload, and
# reporting it would bury the ports that actually matter.
SENSITIVE_PORTS: Dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "Microsoft SQL Server",
    1521: "Oracle",
    2375: "Docker API (unauthenticated)",
    2376: "Docker API",
    3306: "MySQL / MariaDB",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana / OpenSearch Dashboards",
    5984: "CouchDB",
    6379: "Redis",
    8020: "Hadoop NameNode",
    8080: "HTTP alternate / application server",
    8086: "InfluxDB",
    9000: "Portainer / SonarQube",
    9200: "Elasticsearch / OpenSearch",
    9300: "Elasticsearch transport",
    11211: "Memcached",
    27017: "MongoDB",
    5900: "VNC",
}

OPEN_CIDRS = ("0.0.0.0/0", "::/0")


def _ports_in_rule(rule: Dict[str, Any]) -> Tuple[int, int, str]:
    protocol = str(rule.get("ipProtocol", rule.get("IpProtocol", "")))
    from_port = rule.get("fromPort", rule.get("FromPort"))
    to_port = rule.get("toPort", rule.get("ToPort"))
    if protocol == "-1" or from_port in (None, ""):
        return 0, 65535, "all"
    try:
        return int(from_port), int(to_port), protocol
    except (TypeError, ValueError):
        return 0, 65535, protocol


def _rule_is_open(rule: Dict[str, Any]) -> bool:
    ranges = as_list(unwrap(rule, "ipRanges")) + as_list(unwrap(rule, "ipv6Ranges"))
    for entry in ranges:
        for item in as_list(entry):
            if isinstance(item, dict) and item.get("cidrIp") in OPEN_CIDRS:
                return True
            if isinstance(item, dict) and item.get("cidrIpv6") in OPEN_CIDRS:
                return True
            if isinstance(item, str) and item in OPEN_CIDRS:
                return True
    return False


def check_security_groups(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    groups, failure = api.paginate_query(
        "ec2", region, "DescribeSecurityGroups", ("securityGroupInfo",)
    )
    if failure is not None:
        report.record(
            f"ec2:security-groups[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    wide_open: List[str] = []
    exposed_services: List[str] = []
    for group in groups:
        for entry in as_list(group):
            if not isinstance(entry, dict):
                continue
            group_id = entry.get("groupId", "?")
            group_name = entry.get("groupName", "")
            for permission in as_list(unwrap(entry, "ipPermissions")):
                for rule in as_list(permission):
                    if not isinstance(rule, dict) or not _rule_is_open(rule):
                        continue
                    low, high, protocol = _ports_in_rule(rule)
                    if low == 0 and high == 65535:
                        wide_open.append(f"{group_id} ({group_name}): all ports, protocol {protocol}")
                        continue
                    for port, label in SENSITIVE_PORTS.items():
                        if low <= port <= high:
                            exposed_services.append(f"{group_id} ({group_name}): {port}/{label}")

    report.facts[f"security_groups_{region}"] = len(groups)

    if wide_open:
        report.add(
            Finding(
                check_id="EC2-SG-ALL-PORTS-OPEN",
                title="Security group allows every port from the entire internet",
                target=ctx.target.raw,
                resource=f"{region}:security-groups",
                service="EC2",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                summary=(
                    f"{len(wide_open)} security group rule(s) in {region} permit all ports from "
                    f"0.0.0.0/0: {'; '.join(wide_open[:6])}"
                ),
                impact=(
                    "Any instance attached to these groups has its entire listening surface "
                    "exposed to the internet, including services the team never intended to "
                    "publish - debug ports, admin interfaces, database engines, container "
                    "runtimes and anything a future deployment happens to bind. This removes "
                    "the network layer as a control entirely, so every service must defend "
                    "itself on its own, and any new port opened by a later change is public "
                    "the moment it starts listening."
                ),
                poc="\n".join(
                    [
                        f"aws ec2 describe-security-groups --region {region} "
                        "--filters Name=ip-permission.cidr,Values=0.0.0.0/0",
                        "# rules permitting every port:",
                    ]
                    + [f"#   {item}" for item in wide_open[:8]]
                ),
                validation_steps=[
                    "ec2:DescribeSecurityGroups was queried and each ingress rule parsed",
                    "the listed rules combine an all-ports range with the 0.0.0.0/0 or ::/0 CIDR",
                ],
                remediation=(
                    "Replace 0.0.0.0/0 with the specific CIDRs or, better, reference the source "
                    "security group. Restrict administrative access to SSM Session Manager or a "
                    "bastion instead of opening ports."
                ),
                evidence=[],
                references=REFS_EC2,
                details={"rules": wide_open},
            )
        )
    if exposed_services:
        unique = sorted(set(exposed_services))
        report.add(
            Finding(
                check_id="EC2-SG-SENSITIVE-PORT-OPEN",
                title="Security group exposes an administrative or database port to the internet",
                target=ctx.target.raw,
                resource=f"{region}:security-groups",
                service="EC2",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                summary=(
                    f"{len(unique)} security group rule(s) in {region} expose a sensitive port to "
                    f"0.0.0.0/0: {'; '.join(unique[:8])}"
                ),
                impact=(
                    "These are the ports attackers scan for continuously. An open SSH or RDP "
                    "port invites unlimited credential guessing and exposes the service to any "
                    "pre-authentication vulnerability in it; an open database or cache port "
                    "makes a leaked connection string immediately usable rather than blocked by "
                    "the network; an open Docker API or Elasticsearch port is frequently "
                    "unauthenticated by default and yields code execution or data access "
                    "outright. In every case the network control that should contain a "
                    "credential leak or a software vulnerability has been removed."
                ),
                poc="\n".join(
                    [
                        f"aws ec2 describe-security-groups --region {region} "
                        "--filters Name=ip-permission.cidr,Values=0.0.0.0/0",
                        "# exposed:",
                    ]
                    + [f"#   {item}" for item in unique[:10]]
                ),
                validation_steps=[
                    "ec2:DescribeSecurityGroups ingress rules were parsed",
                    "each listed rule permits the named port from 0.0.0.0/0 or ::/0",
                ],
                remediation=(
                    "Scope these rules to known source CIDRs or peer security groups. Move "
                    "administrative access to SSM Session Manager, and keep data stores in "
                    "private subnets reachable only from the application tier."
                ),
                evidence=[],
                references=REFS_EC2,
                details={"rules": unique},
            )
        )

    if not wide_open and not exposed_services:
        report.record(
            f"ec2:security-groups[{region}]", Outcome.NOT_VULNERABLE,
            f"none of the {len(groups)} security groups expose a sensitive port to 0.0.0.0/0",
        )
    else:
        report.record(
            f"ec2:security-groups[{region}]", Outcome.VULNERABLE,
            f"{len(wide_open)} all-port rule(s), {len(set(exposed_services))} sensitive-port rule(s)",
        )


def check_instances(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    """IMDSv1 exposure and secrets in user data - the SSRF-to-credentials chain."""
    reservations, failure = api.paginate_query(
        "ec2", region, "DescribeInstances", ("reservationSet",)
    )
    if failure is not None:
        report.record(
            f"ec2:instances[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    instances: List[Dict[str, Any]] = []
    for reservation in reservations:
        for entry in as_list(reservation):
            if isinstance(entry, dict):
                for item in as_list(unwrap(entry, "instancesSet")):
                    for instance in as_list(item):
                        if isinstance(instance, dict) and instance.get("instanceId"):
                            instances.append(instance)

    imdsv1: List[str] = []
    public_with_role: List[str] = []
    for instance in instances:
        instance_id = instance.get("instanceId", "?")
        state = unwrap(instance, "instanceState", "name")
        if state not in ("running", "stopped", None):
            continue
        tokens = unwrap(instance, "metadataOptions", "httpTokens")
        endpoint = unwrap(instance, "metadataOptions", "httpEndpoint")
        has_role = bool(unwrap(instance, "iamInstanceProfile", "arn"))
        public_ip = instance.get("ipAddress")
        if endpoint != "disabled" and tokens != "required":
            imdsv1.append(f"{instance_id}{' (has instance profile)' if has_role else ''}")
        if public_ip and has_role:
            public_with_role.append(f"{instance_id} ({public_ip})")

    report.facts[f"ec2_instances_{region}"] = len(instances)

    if imdsv1:
        report.add(
            Finding(
                check_id="EC2-IMDSV1-ENABLED",
                title="EC2 instances accept IMDSv1, making any SSRF a credential theft",
                target=ctx.target.raw,
                resource=f"{region}:ec2-instances",
                service="EC2",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                summary=(
                    f"{len(imdsv1)} instance(s) in {region} have HttpTokens set to optional, so "
                    f"the metadata service answers a plain unauthenticated GET: "
                    f"{', '.join(imdsv1[:8])}"
                ),
                impact=(
                    "IMDSv1 responds to any GET originating on the instance, with no header and "
                    "no session token. That turns an ordinary server-side request forgery bug in "
                    "an application - a URL preview, a webhook, an image fetcher, a PDF renderer, "
                    "an XXE - into direct theft of the instance profile credentials, because a "
                    "single attacker-controlled URL is enough to read them. The stolen "
                    "credentials then carry every permission of the instance role, and are "
                    "usable from anywhere in the world until they expire. This is the pivot at "
                    "the centre of nearly every published AWS breach chain, and IMDSv2 closes it "
                    "because its PUT-then-GET token flow cannot be driven through a "
                    "forged GET request."
                ),
                poc="\n".join(
                    [
                        f"aws ec2 describe-instances --region {region} "
                        "--query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]'",
                        "",
                        "# From the instance, or through any SSRF that reaches it:",
                        "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                        "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>",
                        "#   -> AccessKeyId / SecretAccessKey / Token, usable from anywhere",
                        "",
                        "# IMDSv2 would require this two-step flow, which SSRF cannot perform:",
                        "TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token "
                        "-H 'X-aws-ec2-metadata-token-ttl-seconds: 60')",
                    ]
                ),
                validation_steps=[
                    "ec2:DescribeInstances reports MetadataOptions.HttpTokens = optional for "
                    "these instances, with the metadata endpoint enabled",
                    "the instances marked as carrying an instance profile have credentials "
                    "available at that endpoint",
                ],
                remediation=(
                    "Set HttpTokens to required on every instance (ec2:ModifyInstanceMetadataOptions), "
                    "bake it into launch templates and AMIs, set HttpPutResponseHopLimit to 1 so "
                    "containers cannot reach the host metadata, and enforce it account-wide with "
                    "the EC2 instance metadata defaults setting or an SCP."
                ),
                evidence=[],
                references=REFS_EC2,
                details={"instances": imdsv1},
            )
        )
        report.record(
            f"ec2:imds[{region}]", Outcome.VULNERABLE, f"{len(imdsv1)} instance(s) accept IMDSv1"
        )
    else:
        report.record(
            f"ec2:imds[{region}]", Outcome.NOT_VULNERABLE,
            f"all {len(instances)} instance(s) require IMDSv2 or have metadata disabled",
        )

    _check_user_data(ctx, report, api, region, instances)


def _check_user_data(
    ctx: CheckContext, report: TargetReport, api: AwsApi, region: str, instances: List[Dict[str, Any]]
) -> None:
    """User data is readable by anything that reaches IMDS, and is not a secret store."""
    findings: List[Tuple[str, List[sensitive.SecretMatch]]] = []
    inspected = 0
    for instance in instances[: ctx.config.max_resources]:
        instance_id = instance.get("instanceId")
        if not instance_id:
            continue
        result = api.query(
            "ec2", region, "DescribeInstanceAttribute",
            {"InstanceId": instance_id, "Attribute": "userData"},
        )
        inspected += 1
        if not result.ok:
            continue
        encoded = unwrap(result.data, "userData", "value")
        if not encoded:
            continue
        try:
            decoded = base64.b64decode(str(encoded)).decode("utf-8", "replace")
        except (ValueError, TypeError):
            continue
        matches = sensitive.scan_content(f"user-data:{instance_id}", decoded)
        if matches:
            findings.append((instance_id, matches))

    if not findings:
        report.record(
            f"ec2:user-data-secrets[{region}]", Outcome.NOT_VULNERABLE,
            f"no credential material found in the user data of {inspected} inspected instance(s)",
        )
        return

    detail_lines = []
    for instance_id, matches in findings:
        for match in matches:
            detail_lines.append(f"{instance_id}: {match.description} ({match.excerpt})")

    report.add(
        Finding(
            check_id="EC2-USERDATA-SECRETS",
            title="EC2 user data contains credential material",
            target=ctx.target.raw,
            resource=f"{region}:ec2-instances",
            service="EC2",
            severity=Severity.CRITICAL,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            summary=(
                f"User data on {len(findings)} instance(s) in {region} contains secrets: "
                + "; ".join(detail_lines[:6])
            ),
            impact=(
                "User data is not a secret store. It is returned verbatim by the instance "
                "metadata service to anything running on the instance - including a low "
                "privileged process, a compromised dependency, or an application SSRF - and it "
                "is readable through the EC2 API by any principal with ec2:DescribeInstanceAttribute, "
                "a permission commonly granted for read-only inventory access. The credentials "
                "found here therefore have a far larger audience than intended, they are not "
                "rotated when the instance is replaced, and they persist in launch templates and "
                "AMIs long after anyone remembers putting them there."
            ),
            poc="\n".join(
                [
                    f"aws ec2 describe-instance-attribute --region {region} "
                    "--instance-id <id> --attribute userData "
                    "--query UserData.Value --output text | base64 -d",
                    "",
                    "# or from the instance itself, through IMDS:",
                    "curl -s http://169.254.169.254/latest/user-data",
                    "",
                    "# credential material recovered (values redacted):",
                ]
                + [f"#   {line}" for line in detail_lines[:10]]
            ),
            validation_steps=[
                "user data was retrieved through ec2:DescribeInstanceAttribute and base64-decoded",
                "the decoded content matched high-precision secret patterns, with documentation "
                "examples and placeholder values excluded",
            ],
            remediation=(
                "Remove the secrets from user data and treat every value found as compromised - "
                "rotate them now. Move them to Secrets Manager or SSM Parameter Store as "
                "SecureString, and have the instance fetch them at boot using its instance "
                "profile. Rebuild the launch templates and AMIs that carry the old user data."
            ),
            evidence=[],
            references=REFS_EC2,
            details={"instances": [i for i, _ in findings], "matches": detail_lines},
        )
    )
    report.record(
        f"ec2:user-data-secrets[{region}]", Outcome.VULNERABLE,
        f"secrets found in user data of {len(findings)} instance(s)",
    )


def check_public_snapshots_and_images(
    ctx: CheckContext, report: TargetReport, api: AwsApi, region: str
) -> None:
    """EBS snapshots and AMIs shared with 'all' are readable by every AWS account."""
    snapshots, snapshot_failure = api.paginate_query(
        "ec2", region, "DescribeSnapshots", ("snapshotSet",),
        {"OwnerIds.1": "self", "RestorableByUserIds.1": "all"},
    )
    images = []
    image_failure = None
    image_result = api.query(
        "ec2", region, "DescribeImages", {"Owners.1": "self", "ExecutableUsers.1": "all"}
    )
    if image_result.ok:
        for entry in as_list(unwrap(image_result.data, "imagesSet")):
            images.extend([i for i in as_list(entry) if isinstance(i, dict)])
    else:
        image_failure = image_result

    if snapshot_failure is not None and image_failure is not None:
        report.record(
            f"ec2:public-shared-artifacts[{region}]",
            Outcome.INCONCLUSIVE if snapshot_failure.denied else Outcome.ERROR,
            snapshot_failure.describe_failure(),
        )
        return

    public_snapshots = [
        s.get("snapshotId", "?")
        for entry in snapshots
        for s in as_list(entry)
        if isinstance(s, dict)
    ]
    public_images = [i.get("imageId", "?") for i in images]

    if not public_snapshots and not public_images:
        report.record(
            f"ec2:public-shared-artifacts[{region}]", Outcome.NOT_VULNERABLE,
            "no EBS snapshot or AMI owned by this account is shared publicly",
        )
        return

    resources = []
    if public_snapshots:
        resources.append(f"{len(public_snapshots)} EBS snapshot(s)")
    if public_images:
        resources.append(f"{len(public_images)} AMI(s)")

    report.add(
        Finding(
            check_id="EC2-PUBLIC-SNAPSHOT-OR-AMI",
            title="EBS snapshots or AMIs are shared with every AWS account",
            target=ctx.target.raw,
            resource=f"{region}:ec2",
            service="EC2",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
            summary=(
                f"{' and '.join(resources)} owned by this account in {region} are marked public: "
                + ", ".join((public_snapshots + public_images)[:8])
            ),
            impact=(
                "A public snapshot or AMI is a complete copy of a disk that anyone with an AWS "
                "account can restore into their own account and mount at leisure. Whatever was "
                "on that volume is disclosed in full: application source, configuration files, "
                "database contents, SSH host and user keys, cloud credentials cached by the SDK, "
                "shell history and log files. There is no access log to review afterwards, so "
                "the only safe assumption is that the data has been taken. Public snapshots are "
                "actively harvested at scale by researchers and attackers alike."
            ),
            poc="\n".join(
                [
                    f"aws ec2 describe-snapshots --region {region} --owner-ids self "
                    "--restorable-by-user-ids all --query 'Snapshots[].SnapshotId'",
                    f"aws ec2 describe-images --region {region} --owners self "
                    "--executable-users all --query 'Images[].ImageId'",
                    "",
                    "# from any unrelated AWS account:",
                    f"aws ec2 create-volume --region {region} --snapshot-id <snapshot> "
                    "--availability-zone <az>",
                    "# attach the volume to an instance and read the filesystem",
                ]
            ),
            validation_steps=[
                "the listed artefacts are owned by this account",
                "they are returned when filtering for restorable/executable by 'all', which is "
                "the AWS representation of public sharing",
            ],
            remediation=(
                "Remove the public share immediately (ec2:ModifySnapshotAttribute / "
                "ModifyImageAttribute with Remove Group=all), then treat the contents as "
                "disclosed: rotate every credential that was on those volumes. Enable EBS "
                "snapshot block public access for the account so it cannot recur."
            ),
            evidence=[],
            references=REFS_EC2,
            details={"snapshots": public_snapshots, "images": public_images},
        )
    )
    report.record(
        f"ec2:public-shared-artifacts[{region}]", Outcome.VULNERABLE,
        f"{' and '.join(resources)} publicly shared",
    )


# ---------------------------------------------------------------------------
# RDS
# ---------------------------------------------------------------------------


def check_rds(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    instances, failure = api.paginate_query(
        "rds", region, "DescribeDBInstances",
        ("DescribeDBInstancesResult", "DBInstances"),
    )
    if failure is not None:
        report.record(
            f"rds:instances[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    public: List[str] = []
    unencrypted: List[str] = []
    no_backup: List[str] = []
    for instance in instances:
        if not isinstance(instance, dict):
            continue
        identifier = instance.get("DBInstanceIdentifier", "?")
        engine = instance.get("Engine", "?")
        if str(instance.get("PubliclyAccessible", "")).lower() == "true":
            endpoint = unwrap(instance, "Endpoint", "Address") or "?"
            public.append(f"{identifier} ({engine}) at {endpoint}")
        if str(instance.get("StorageEncrypted", "")).lower() != "true":
            unencrypted.append(f"{identifier} ({engine})")
        if str(instance.get("BackupRetentionPeriod", "0")) == "0":
            no_backup.append(identifier)

    report.facts[f"rds_instances_{region}"] = len(instances)

    if public:
        report.add(
            Finding(
                check_id="RDS-PUBLICLY-ACCESSIBLE",
                title="RDS instance is configured as publicly accessible",
                target=ctx.target.raw,
                resource=f"{region}:rds",
                service="RDS",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                summary=(
                    f"{len(public)} RDS instance(s) in {region} have PubliclyAccessible set to "
                    f"true: {'; '.join(public[:6])}"
                ),
                impact=(
                    "A publicly accessible instance is given a public DNS name and, if the "
                    "security group permits it, accepts connections from anywhere on the "
                    "internet. Engine authentication becomes the only remaining barrier, which "
                    "means unlimited credential guessing at network speed, direct exposure to "
                    "any pre-authentication flaw in the engine, and - most importantly - a "
                    "database connection string leaked anywhere else (a public bucket, a mobile "
                    "app bundle, a repository, a CI log) becomes immediately usable instead of "
                    "being stopped by the network."
                ),
                poc="\n".join(
                    [
                        f"aws rds describe-db-instances --region {region} "
                        "--query 'DBInstances[?PubliclyAccessible].[DBInstanceIdentifier,"
                        "Endpoint.Address,Engine]'",
                        "",
                        "# confirm reachability from outside the VPC:",
                        "nc -vz <endpoint> <port>",
                    ]
                ),
                validation_steps=[
                    "rds:DescribeDBInstances reports PubliclyAccessible=true for these instances",
                ],
                remediation=(
                    "Set PubliclyAccessible to false, move the instance into private subnets, "
                    "and scope the security group to the application tier. Reach the database "
                    "through a bastion, SSM port forwarding or a VPN."
                ),
                evidence=[],
                references=[
                    "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"
                ],
                details={"instances": public},
            )
        )
    if unencrypted:
        report.add(
            Finding(
                check_id="RDS-STORAGE-NOT-ENCRYPTED",
                title="RDS storage is not encrypted at rest",
                target=ctx.target.raw,
                resource=f"{region}:rds",
                service="RDS",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                summary=(
                    f"{len(unencrypted)} RDS instance(s) in {region} have StorageEncrypted=false: "
                    f"{', '.join(unencrypted[:8])}"
                ),
                impact=(
                    "Without encryption at rest, the underlying volumes and every automated "
                    "snapshot are stored in plaintext. Anyone who obtains a snapshot - through "
                    "an over-broad rds:CopyDBSnapshot grant, an accidental public share, or a "
                    "compromised backup account - reads the database directly, with no key to "
                    "obtain and no KMS grant to bypass. Encryption cannot be enabled in place, "
                    "so this requires a planned migration rather than a setting change."
                ),
                poc=(
                    f"aws rds describe-db-instances --region {region} "
                    "--query 'DBInstances[?!StorageEncrypted].DBInstanceIdentifier'"
                ),
                validation_steps=["rds:DescribeDBInstances reports StorageEncrypted=false"],
                remediation=(
                    "Create an encrypted snapshot copy with a customer-managed KMS key, restore "
                    "it into a new encrypted instance and cut over. Set encryption as the "
                    "default in your provisioning templates."
                ),
                evidence=[],
                references=[],
                details={"instances": unencrypted},
            )
        )
    if no_backup:
        report.add(
            Finding(
                check_id="RDS-BACKUPS-DISABLED",
                title="RDS automated backups are disabled",
                target=ctx.target.raw,
                resource=f"{region}:rds",
                service="RDS",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                summary=(
                    f"{len(no_backup)} RDS instance(s) in {region} have a backup retention "
                    f"period of 0: {', '.join(no_backup[:8])}"
                ),
                impact=(
                    "With no automated backups there is no point-in-time recovery, so a "
                    "ransomware event, a destructive API call by a compromised credential, or "
                    "an ordinary bad migration is unrecoverable. This turns an incident that "
                    "should cost hours into permanent data loss, and it removes the option of "
                    "restoring to a point before an intrusion began."
                ),
                poc=(
                    f"aws rds describe-db-instances --region {region} "
                    "--query 'DBInstances[?BackupRetentionPeriod==`0`].DBInstanceIdentifier'"
                ),
                validation_steps=["rds:DescribeDBInstances reports BackupRetentionPeriod=0"],
                remediation="Set a retention period of at least 7 days and enable deletion protection.",
                evidence=[],
                references=[],
                details={"instances": no_backup},
            )
        )

    if public or unencrypted or no_backup:
        report.record(
            f"rds:instances[{region}]", Outcome.VULNERABLE,
            f"{len(public)} public, {len(unencrypted)} unencrypted, {len(no_backup)} without backups",
        )
    else:
        report.record(
            f"rds:instances[{region}]", Outcome.NOT_VULNERABLE,
            f"all {len(instances)} RDS instance(s) are private, encrypted and backed up",
        )

    _check_rds_public_snapshots(ctx, report, api, region)


def _check_rds_public_snapshots(
    ctx: CheckContext, report: TargetReport, api: AwsApi, region: str
) -> None:
    snapshots, failure = api.paginate_query(
        "rds", region, "DescribeDBSnapshots",
        ("DescribeDBSnapshotsResult", "DBSnapshots"), {"SnapshotType": "manual"},
    )
    if failure is not None:
        report.record(
            f"rds:public-snapshots[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    public: List[str] = []
    for snapshot in snapshots[: ctx.config.max_resources]:
        if not isinstance(snapshot, dict):
            continue
        identifier = snapshot.get("DBSnapshotIdentifier")
        if not identifier:
            continue
        attributes = api.query(
            "rds", region, "DescribeDBSnapshotAttributes", {"DBSnapshotIdentifier": identifier}
        )
        if not attributes.ok:
            continue
        entries = as_list(
            unwrap(
                attributes.data,
                "DescribeDBSnapshotAttributesResult",
                "DBSnapshotAttributesResult",
                "DBSnapshotAttributes",
            )
        )
        for entry in entries:
            for attribute in as_list(entry):
                if not isinstance(attribute, dict):
                    continue
                if attribute.get("AttributeName") != "restore":
                    continue
                # Element equality only. A substring test here would flag a
                # snapshot shared with an account whose alias merely contains
                # "all" - the same unanchored-match mistake this tool reports
                # in CodeBuild webhook filters.
                values: List[str] = []
                for entry in as_list(unwrap(attribute, "AttributeValues")):
                    for value in as_list(entry):
                        if isinstance(value, str):
                            values.append(value.strip())
                if "all" in values:
                    public.append(identifier)

    if not public:
        report.record(
            f"rds:public-snapshots[{region}]", Outcome.NOT_VULNERABLE,
            f"none of the {len(snapshots)} manual RDS snapshot(s) are shared publicly",
        )
        return

    report.add(
        Finding(
            check_id="RDS-PUBLIC-SNAPSHOT",
            title="RDS snapshot is shared with every AWS account",
            target=ctx.target.raw,
            resource=f"{region}:rds-snapshots",
            service="RDS",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
            summary=(
                f"{len(public)} manual RDS snapshot(s) in {region} have their restore attribute "
                f"set to 'all': {', '.join(public[:6])}"
            ),
            impact=(
                "Any AWS account can restore these snapshots into their own environment and "
                "query the database at leisure, with their own master password. That is a "
                "complete disclosure of the data set - customer records, credentials, tokens "
                "and anything else the schema holds - with no log entry in this account to show "
                "it happened."
            ),
            poc="\n".join(
                [
                    f"aws rds describe-db-snapshot-attributes --region {region} "
                    "--db-snapshot-identifier <id>",
                    "#   AttributeName=restore, AttributeValues=[all]",
                    "",
                    "# from any unrelated AWS account:",
                    f"aws rds restore-db-instance-from-db-snapshot --region {region} "
                    "--db-instance-identifier stolen --db-snapshot-identifier <arn>",
                ]
            ),
            validation_steps=[
                "rds:DescribeDBSnapshotAttributes returns the restore attribute containing 'all'",
            ],
            remediation=(
                "Remove the public share (rds:ModifyDBSnapshotAttribute --values-to-remove all), "
                "then rotate every credential stored in the database and treat the data as "
                "disclosed."
            ),
            evidence=[],
            references=[],
            details={"snapshots": public},
        )
    )
    report.record(
        f"rds:public-snapshots[{region}]", Outcome.VULNERABLE, f"{len(public)} public snapshot(s)"
    )


# ---------------------------------------------------------------------------
# Lambda
# ---------------------------------------------------------------------------


def check_lambda(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    result = api.rest("lambda", region, "GET", "/2015-03-31/functions/", action="ListFunctions")
    if not result.ok:
        report.record(
            f"lambda:functions[{region}]",
            Outcome.INCONCLUSIVE if result.denied else Outcome.ERROR,
            result.describe_failure(),
        )
        return

    functions = (result.data or {}).get("Functions", []) if isinstance(result.data, dict) else []
    env_secrets: List[str] = []
    public_functions: List[str] = []

    for function in functions[: ctx.config.max_resources]:
        name = function.get("FunctionName", "?")
        variables = unwrap(function, "Environment", "Variables") or {}
        if isinstance(variables, dict):
            blob = "\n".join(f"{key}={value}" for key, value in variables.items())
            for match in sensitive.scan_content(f"lambda:{name}", blob):
                env_secrets.append(f"{name}: {match.description} in an environment variable ({match.excerpt})")
            for key in variables:
                if re.search(r"(?i)(password|passwd|secret|token|api_?key|private_?key)", str(key)):
                    if not any(name in item for item in env_secrets):
                        env_secrets.append(f"{name}: environment variable named {key}")

        policy = api.rest(
            "lambda", region, "GET",
            f"/2015-03-31/functions/{url_path_quote(name)}/policy", action="GetPolicy",
        )
        if policy.ok and isinstance(policy.data, dict):
            actions = policy_documents_are_wildcard(policy.data.get("Policy", "{}"))
            if actions:
                public_functions.append(f"{name}: {', '.join(actions[:4])}")

    report.facts[f"lambda_functions_{region}"] = len(functions)

    if env_secrets:
        report.add(
            Finding(
                check_id="LAMBDA-ENV-SECRETS",
                title="Lambda environment variables contain credential material",
                target=ctx.target.raw,
                resource=f"{region}:lambda",
                service="Lambda",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                summary=(
                    f"{len(env_secrets)} Lambda environment variable finding(s) in {region}: "
                    + "; ".join(env_secrets[:6])
                ),
                impact=(
                    "Lambda environment variables are returned in plaintext by "
                    "lambda:GetFunctionConfiguration and lambda:ListFunctions, so every "
                    "principal with read-only Lambda access - a very commonly granted "
                    "permission - can read these secrets. They are also visible in the console, "
                    "in CloudFormation and Terraform state, and to any code running inside the "
                    "function, including a compromised dependency. The secrets grant whatever "
                    "the downstream system grants, which typically reaches well beyond this "
                    "AWS account."
                ),
                poc="\n".join(
                    [
                        f"aws lambda list-functions --region {region} "
                        "--query 'Functions[].[FunctionName,Environment.Variables]'",
                        "",
                        "# recovered (values redacted):",
                    ]
                    + [f"#   {item}" for item in env_secrets[:10]]
                ),
                validation_steps=[
                    "function configuration was read through the Lambda API",
                    "environment variable values matched high-precision secret patterns, or the "
                    "variable name itself denotes a credential",
                ],
                remediation=(
                    "Move these values to Secrets Manager or SSM Parameter Store as SecureString "
                    "and fetch them at runtime with the execution role. Rotate everything found "
                    "here - it has been readable by every Lambda reader in the account. At "
                    "minimum, encrypt environment variables with a customer-managed KMS key so "
                    "reading them requires a separate grant."
                ),
                evidence=[],
                references=["https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html"],
                details={"findings": env_secrets},
            )
        )
    if public_functions:
        report.add(
            Finding(
                check_id="LAMBDA-PUBLIC-RESOURCE-POLICY",
                title="Lambda function policy allows invocation by any principal",
                target=ctx.target.raw,
                resource=f"{region}:lambda",
                service="Lambda",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
                summary=(
                    f"{len(public_functions)} function(s) in {region} have a resource policy "
                    f"granting Principal \"*\" with no condition: {'; '.join(public_functions[:5])}"
                ),
                impact=(
                    "Anyone can invoke these functions, so all authorisation must live inside "
                    "the handler and any gap there is directly reachable. The function runs with "
                    "its execution role, so an injection flaw in the handler becomes AWS "
                    "credential access. Invocation is also billable and concurrency-limited, so "
                    "an attacker can drive cost and exhaust the account concurrency pool, "
                    "starving unrelated functions in the same region."
                ),
                poc=(
                    f"aws lambda get-policy --region {region} --function-name <name> "
                    "--query Policy --output text | python -m json.tool"
                ),
                validation_steps=[
                    "lambda:GetPolicy returned a resource policy with an Allow statement whose "
                    "Principal is \"*\"",
                    "the statement carries no Condition (a SourceArn or SourceAccount condition "
                    "would scope it, and such statements are not reported)",
                ],
                remediation=(
                    "Replace the wildcard principal with the specific service principal and add "
                    "SourceArn/SourceAccount conditions, or the specific account and role ARNs "
                    "that must invoke the function."
                ),
                evidence=[],
                references=[],
                details={"functions": public_functions},
            )
        )

    if not env_secrets and not public_functions:
        report.record(
            f"lambda:functions[{region}]", Outcome.NOT_VULNERABLE,
            f"none of the {len(functions)} function(s) expose secrets or allow public invocation",
        )
    else:
        report.record(
            f"lambda:functions[{region}]", Outcome.VULNERABLE,
            f"{len(env_secrets)} env-secret finding(s), {len(public_functions)} public function(s)",
        )


# ---------------------------------------------------------------------------
# ECR and CodeBuild - the supply chain surface
# ---------------------------------------------------------------------------


def check_ecr(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    repositories, failure = api.paginate_json(
        "ecr", region, "DescribeRepositories", "repositories", token_field="nextToken"
    )
    if failure is not None:
        report.record(
            f"ecr:repositories[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    public: List[str] = []
    no_scanning: List[str] = []
    mutable: List[str] = []
    for repository in repositories[: ctx.config.max_resources]:
        name = repository.get("repositoryName", "?")
        if str(unwrap(repository, "imageScanningConfiguration", "scanOnPush")).lower() != "true":
            no_scanning.append(name)
        if repository.get("imageTagMutability") == "MUTABLE":
            mutable.append(name)
        policy = api.json_rpc("ecr", region, "GetRepositoryPolicy", {"repositoryName": name})
        if policy.ok and isinstance(policy.data, dict):
            actions = policy_documents_are_wildcard(policy.data.get("policyText", "{}"))
            if actions:
                public.append(f"{name}: {', '.join(actions[:4])}")

    if public:
        report.add(
            Finding(
                check_id="ECR-PUBLIC-REPOSITORY-POLICY",
                title="Container registry repository is readable by any principal",
                target=ctx.target.raw,
                resource=f"{region}:ecr",
                service="ECR",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                summary=(
                    f"{len(public)} ECR repository/repositories in {region} grant Principal \"*\" "
                    f"with no condition: {'; '.join(public[:5])}"
                ),
                impact=(
                    "Container images are a filesystem plus a build history. Anyone who can pull "
                    "these images gets the application source, the dependency manifest, and - "
                    "very often - credentials baked into a layer during the build, which remain "
                    "readable in the layer history even if a later layer deletes the file. If "
                    "the policy also permits push actions, an attacker replaces the image that "
                    "the cluster deploys, which is a direct supply-chain compromise of every "
                    "workload pulling that tag."
                ),
                poc=(
                    f"aws ecr get-repository-policy --region {region} --repository-name <name>\n"
                    f"aws ecr batch-get-image --region {region} --repository-name <name> "
                    "--image-ids imageTag=latest"
                ),
                validation_steps=[
                    "ecr:GetRepositoryPolicy returned a policy allowing Principal \"*\" with no "
                    "Condition",
                ],
                remediation=(
                    "Restrict the repository policy to the specific accounts, roles or "
                    "organisation that must pull. Never grant push actions to a wildcard "
                    "principal. Scan existing image layers for embedded credentials and rotate "
                    "anything found."
                ),
                evidence=[],
                references=[],
                details={"repositories": public},
            )
        )
    if no_scanning or mutable:
        report.add(
            Finding(
                check_id="ECR-WEAK-IMAGE-CONTROLS",
                title="Container repositories lack scan-on-push or immutable tags",
                target=ctx.target.raw,
                resource=f"{region}:ecr",
                service="ECR",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                summary=(
                    f"{len(no_scanning)} repository/repositories have scan-on-push disabled and "
                    f"{len(mutable)} allow mutable tags in {region}."
                ),
                impact=(
                    "Mutable tags mean the image behind a tag can be replaced without the tag "
                    "changing, so a deployment pinned to `:latest` or `:prod` can silently "
                    "receive different content than the one that was reviewed and tested - the "
                    "core mechanic of a registry-side supply-chain attack. Without scan-on-push, "
                    "images with known-vulnerable packages enter the registry unflagged and are "
                    "discovered only after deployment, if at all."
                ),
                poc=f"aws ecr describe-repositories --region {region}",
                validation_steps=[
                    "ecr:DescribeRepositories reports scanOnPush=false or "
                    "imageTagMutability=MUTABLE for these repositories",
                ],
                remediation=(
                    "Set imageTagMutability to IMMUTABLE, enable enhanced scanning through "
                    "Amazon Inspector, and deploy by image digest rather than by tag."
                ),
                evidence=[],
                references=[],
                details={"no_scanning": no_scanning, "mutable_tags": mutable},
            )
        )

    if not (public or no_scanning or mutable):
        report.record(
            f"ecr:repositories[{region}]", Outcome.NOT_VULNERABLE,
            f"all {len(repositories)} repository/repositories are private with scanning and immutable tags",
        )
    else:
        report.record(
            f"ecr:repositories[{region}]", Outcome.VULNERABLE,
            f"{len(public)} public, {len(no_scanning)} unscanned, {len(mutable)} mutable-tag",
        )


# A webhook filter pattern that is not anchored at both ends matches any string
# that merely contains the expected value. This is precisely the flaw behind the
# AWS CodeBuild webhook bypass: an actor id filter of `755743` also matched
# `226755743`, letting an attacker-created account trigger trusted builds.
_ANCHORED = re.compile(r"^\^.*\$$")


def check_codebuild(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    names, failure = api.paginate_json("codebuild", region, "ListProjects", "projects")
    if failure is not None:
        report.record(
            f"codebuild:projects[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return
    if not names:
        report.record(f"codebuild:projects[{region}]", Outcome.NOT_VULNERABLE, "no CodeBuild projects")
        return

    detail = api.json_rpc(
        "codebuild", region, "BatchGetProjects", {"names": [str(n) for n in names[:100]]}
    )
    if not detail.ok:
        report.record(
            f"codebuild:projects[{region}]",
            Outcome.INCONCLUSIVE if detail.denied else Outcome.ERROR,
            detail.describe_failure(),
        )
        return

    projects = (detail.data or {}).get("projects", []) if isinstance(detail.data, dict) else []
    plaintext_secrets: List[str] = []
    unanchored_filters: List[str] = []
    privileged: List[str] = []

    for project in projects:
        name = project.get("name", "?")
        for variable in as_list(unwrap(project, "environment", "environmentVariables")):
            if not isinstance(variable, dict):
                continue
            if variable.get("type", "PLAINTEXT") != "PLAINTEXT":
                continue
            key = str(variable.get("name", ""))
            value = str(variable.get("value", ""))
            matches = sensitive.scan_content(f"codebuild:{name}", f"{key}={value}")
            if matches:
                plaintext_secrets.append(
                    f"{name}: {matches[0].description} in plaintext variable {key} ({matches[0].excerpt})"
                )
            elif re.search(r"(?i)(password|secret|token|api_?key|private_?key|credential)", key):
                plaintext_secrets.append(f"{name}: plaintext environment variable named {key}")

        if str(unwrap(project, "environment", "privilegedMode")).lower() == "true":
            privileged.append(name)

        for group in as_list(unwrap(project, "webhook", "filterGroups")):
            for filters in as_list(group):
                for entry in as_list(filters):
                    if not isinstance(entry, dict):
                        continue
                    filter_type = entry.get("type", "")
                    pattern = str(entry.get("pattern", ""))
                    if filter_type in ("ACTOR_ACCOUNT_ID", "HEAD_REF", "BASE_REF", "FILE_PATH"):
                        if pattern and not _ANCHORED.match(pattern):
                            unanchored_filters.append(f"{name}: {filter_type} pattern '{pattern}'")

    if plaintext_secrets:
        report.add(
            Finding(
                check_id="CODEBUILD-PLAINTEXT-SECRETS",
                title="CodeBuild project stores secrets as plaintext environment variables",
                target=ctx.target.raw,
                resource=f"{region}:codebuild",
                service="CodeBuild",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                summary=(
                    f"{len(plaintext_secrets)} plaintext secret(s) in CodeBuild project "
                    f"configuration in {region}: {'; '.join(plaintext_secrets[:5])}"
                ),
                impact=(
                    "Plaintext build variables are readable by anyone with "
                    "codebuild:BatchGetProjects, and they are echoed into build logs whenever a "
                    "buildspec runs `env` or a tool prints its configuration - which puts them "
                    "into CloudWatch Logs, where a much wider group can read them. Build "
                    "credentials are typically high-value by nature: registry push tokens, "
                    "deployment roles, signing keys and package-manager tokens. A leak here is a "
                    "supply-chain compromise, not just a credential loss."
                ),
                poc=(
                    f"aws codebuild batch-get-projects --region {region} --names <project> "
                    "--query 'projects[].environment.environmentVariables'"
                ),
                validation_steps=[
                    "codebuild:BatchGetProjects returned environment variables of type PLAINTEXT",
                    "the values matched high-precision secret patterns, or the variable name "
                    "denotes a credential",
                ],
                remediation=(
                    "Change the variable type to SECRETS_MANAGER or PARAMETER_STORE so the value "
                    "is resolved at build time and never stored in the project. Rotate every "
                    "secret found here and purge the build logs that contain it."
                ),
                evidence=[],
                references=["https://github.com/RhinoSecurityLabs/cloudgoat"],
                details={"findings": plaintext_secrets},
            )
        )
    if unanchored_filters:
        report.add(
            Finding(
                check_id="CODEBUILD-UNANCHORED-WEBHOOK-FILTER",
                title="CodeBuild webhook filter pattern is not anchored, permitting bypass",
                target=ctx.target.raw,
                resource=f"{region}:codebuild",
                service="CodeBuild",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                summary=(
                    f"{len(unanchored_filters)} webhook filter pattern(s) in {region} lack the "
                    f"^ and $ anchors: {'; '.join(unanchored_filters[:5])}"
                ),
                impact=(
                    "CodeBuild treats these patterns as unanchored regular expressions, so a "
                    "filter meant to allow one trusted value also matches any value that merely "
                    "contains it. For an ACTOR_ACCOUNT_ID filter this is an authentication "
                    "bypass: because provider account ids are assigned sequentially and grow in "
                    "length, an attacker can obtain an id that contains the trusted id as a "
                    "substring and trigger builds as though they were the trusted maintainer. "
                    "The build then runs attacker-controlled buildspec content with the project "
                    "service role, which reaches the artefact store, the registry and any "
                    "deployment target - a full supply-chain compromise. A branch-filter bypass "
                    "of the same shape lets an unreviewed branch run production pipelines."
                ),
                poc="\n".join(
                    [
                        f"aws codebuild batch-get-projects --region {region} --names <project> "
                        "--query 'projects[].webhook.filterGroups'",
                        "# unanchored patterns found:",
                    ]
                    + [f"#   {item}" for item in unanchored_filters[:8]]
                    + [
                        "",
                        "# e.g. pattern '755743' also matches actor id '226755743',",
                        "# so an account the attacker controls satisfies the filter.",
                    ]
                ),
                validation_steps=[
                    "the project webhook filter groups were retrieved through the CodeBuild API",
                    "the listed patterns do not begin with ^ and end with $, so they match on "
                    "substring rather than on equality",
                ],
                remediation=(
                    "Anchor every filter pattern (^value$). For actor filters prefer an explicit "
                    "allow-list of account ids, each anchored, and scope the project service "
                    "role to the minimum the build needs so a bypass is not immediately fatal."
                ),
                evidence=[],
                references=[
                    "https://docs.aws.amazon.com/codebuild/latest/userguide/github-webhook.html"
                ],
                details={"filters": unanchored_filters},
            )
        )
    if privileged:
        report.record(
            f"codebuild:privileged[{region}]", Outcome.VULNERABLE,
            f"{len(privileged)} project(s) run in privileged mode with Docker socket access",
        )

    if not (plaintext_secrets or unanchored_filters):
        report.record(
            f"codebuild:projects[{region}]", Outcome.NOT_VULNERABLE,
            f"no plaintext secrets or unanchored webhook filters in {len(projects)} project(s)",
        )
    else:
        report.record(
            f"codebuild:projects[{region}]", Outcome.VULNERABLE,
            f"{len(plaintext_secrets)} secret finding(s), {len(unanchored_filters)} unanchored filter(s)",
        )


# ---------------------------------------------------------------------------
# SSM Parameter Store and Secrets Manager
# ---------------------------------------------------------------------------


def check_parameter_store(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    parameters, failure = api.paginate_json("ssm", region, "DescribeParameters", "Parameters")
    if failure is not None:
        report.record(
            f"ssm:parameters[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    plaintext: List[str] = []
    for parameter in parameters:
        name = str(parameter.get("Name", ""))
        if parameter.get("Type") == "SecureString":
            continue
        if re.search(r"(?i)(password|passwd|secret|token|api_?key|private_?key|credential)", name):
            plaintext.append(f"{name} (Type={parameter.get('Type')})")

    if not plaintext:
        report.record(
            f"ssm:parameters[{region}]", Outcome.NOT_VULNERABLE,
            f"no secret-named parameter among {len(parameters)} is stored unencrypted",
        )
        return

    report.add(
        Finding(
            check_id="SSM-PLAINTEXT-SECRET-PARAMETER",
            title="Secrets are stored in SSM Parameter Store without encryption",
            target=ctx.target.raw,
            resource=f"{region}:ssm",
            service="SSM",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            summary=(
                f"{len(plaintext)} parameter(s) in {region} have credential-style names but are "
                f"stored as String rather than SecureString: {', '.join(plaintext[:8])}"
            ),
            impact=(
                "A String parameter is stored and returned in plaintext, so reading it requires "
                "only ssm:GetParameter - there is no KMS decrypt grant acting as a second "
                "control, and no separate CloudTrail KMS event to alert on. Any principal with "
                "broad SSM read access, which is routinely granted to instances and CI roles, "
                "can retrieve these values."
            ),
            poc=(
                f"aws ssm describe-parameters --region {region} "
                "--query 'Parameters[?Type!=`SecureString`].[Name,Type]'\n"
                f"aws ssm get-parameter --region {region} --name <name> --query Parameter.Value"
            ),
            validation_steps=[
                "ssm:DescribeParameters reports these parameters with Type String or StringList",
                "the parameter names denote credential material",
                "parameter values were not retrieved during this assessment",
            ],
            remediation=(
                "Recreate these as SecureString parameters encrypted with a customer-managed KMS "
                "key, restrict kms:Decrypt to the roles that need them, and rotate the values - "
                "they have been readable without a decrypt grant."
            ),
            evidence=[],
            references=[],
            details={"parameters": plaintext},
        )
    )
    report.record(
        f"ssm:parameters[{region}]", Outcome.VULNERABLE, f"{len(plaintext)} unencrypted secret parameter(s)"
    )


def check_secrets_manager(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    secrets, failure = api.paginate_json("secretsmanager", region, "ListSecrets", "SecretList")
    if failure is not None:
        report.record(
            f"secretsmanager:policies[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    shared: List[str] = []
    for secret in secrets[: ctx.config.max_resources]:
        name = secret.get("Name", "?")
        policy = api.json_rpc("secretsmanager", region, "GetResourcePolicy", {"SecretId": name})
        if policy.ok and isinstance(policy.data, dict):
            actions = policy_documents_are_wildcard(policy.data.get("ResourcePolicy") or "{}")
            if actions:
                shared.append(f"{name}: {', '.join(actions[:4])}")

    if not shared:
        report.record(
            f"secretsmanager:policies[{region}]", Outcome.NOT_VULNERABLE,
            f"none of the {len(secrets)} secret(s) have a wildcard-principal resource policy",
        )
        return

    report.add(
        Finding(
            check_id="SECRETSMANAGER-PUBLIC-POLICY",
            title="Secrets Manager secret is readable by any principal",
            target=ctx.target.raw,
            resource=f"{region}:secretsmanager",
            service="Secrets Manager",
            severity=Severity.CRITICAL,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
            summary=(
                f"{len(shared)} secret(s) in {region} have a resource policy allowing Principal "
                f"\"*\" with no condition: {'; '.join(shared[:5])}"
            ),
            impact=(
                "The one place in the account explicitly designated for secrets is readable by "
                "any AWS principal. Whatever these secrets protect - databases, third-party "
                "APIs, signing keys, partner integrations - is compromised, and the exposure "
                "extends beyond this account to every system those credentials authenticate to."
            ),
            poc=(
                f"aws secretsmanager get-resource-policy --region {region} --secret-id <name>\n"
                f"aws secretsmanager get-secret-value --region {region} --secret-id <name>"
            ),
            validation_steps=[
                "secretsmanager:GetResourcePolicy returned a policy with an unconditional "
                "Principal \"*\" Allow statement",
                "secret values were not retrieved during this assessment",
            ],
            remediation=(
                "Delete or scope the resource policy to specific account and role ARNs, then "
                "rotate every affected secret - assume it has been read."
            ),
            evidence=[],
            references=[],
            details={"secrets": shared},
        )
    )
    report.record(
        f"secretsmanager:policies[{region}]", Outcome.VULNERABLE,
        f"{len(shared)} secret(s) with a wildcard resource policy",
    )

