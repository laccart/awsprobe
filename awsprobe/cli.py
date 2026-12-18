"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .checks.base import ScanConfig
from .engine import scan
from .findings import Confidence, Severity
from .http import DEFAULT_USER_AGENT, HttpClient
from .reporting import render_console, render_html
from .sigv4 import Credentials, caller_identity
from .targets import Target, TargetKind, load_targets

EPILOG = """\
input formats (any of these is a valid AWS address):
  https://bucket.s3.amazonaws.com        https://s3.eu-west-1.amazonaws.com/bucket
  bucket.s3-website-us-east-1.amazonaws.com   s3://bucket/prefix
  arn:aws:s3:::bucket/key                my-company-backups
  https://d123.cloudfront.net            https://abc.execute-api.us-east-1.amazonaws.com/prod
  https://fn.lambda-url.eu-west-1.on.aws db.abc123.us-east-1.rds.amazonaws.com
  us-east-1:1a2b3c4d-....-1e2f3a4b5c6d   (Cognito identity pool id, unauthenticated)
  aws:account                            (credentialed assessment of the whole account)
  assets.example.com                     (service identified from the response)

examples:
  awsprobe https://example-bucket.s3.amazonaws.com
  awsprobe -l targets.txt --output-dir ./report
  awsprobe -l targets.txt --fetch-samples --html report.html
  awsprobe s3://target-bucket --test-write --authorized
  awsprobe -l targets.txt --profile pentest        # also detect AuthenticatedUsers exposure
  awsprobe us-east-1:1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d     # Cognito guest credentials
  awsprobe --assess-account --profile pentest -o ./report     # IAM privesc + account posture
  awsprobe --assess-account --profile pentest --regions eu-west-1,us-east-1
  awsprobe --ssrf-url 'https://app/preview?url=FUZZ' --authorized
  cat targets.txt | awsprobe --html report.html

exit codes:
  0  no finding reached the --fail-on threshold
  1  at least one finding reached the --fail-on threshold
  2  usage or configuration error
"""

AUTHORISATION_NOTICE = (
    "AWSProbe sends requests to the addresses you supply. Only scan infrastructure "
    "you own or have written permission to test."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awsprobe",
        description=(
            "AWSProbe - evidence-driven scanner for AWS misconfigurations that carry a "
            "real security impact. Every reported finding is proven with a "
            "reproducible proof of concept."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    source = parser.add_argument_group("targets")
    source.add_argument("targets", nargs="*", help="one or more AWS addresses")
    source.add_argument(
        "-t", "--target", action="append", default=[], metavar="ADDRESS",
        help="an AWS address (repeatable)",
    )
    source.add_argument(
        "-l", "--list", dest="list_file", metavar="FILE",
        help="file with one AWS address per line (# starts a comment)",
    )
    source.add_argument(
        "--stdin", action="store_true",
        help="read addresses from standard input (also implied by a bare - argument, or by "
             "piping input when no other target is given)",
    )
    source.add_argument(
        "--key", action="append", default=[], metavar="OBJECT_KEY",
        help="object key to test read access against, for buckets that deny listing "
             "(repeatable)",
    )

    depth = parser.add_argument_group("probe depth")
    depth.add_argument(
        "--max-keys", type=int, default=100, metavar="N",
        help="object keys to request per listing (default: 100)",
    )
    depth.add_argument(
        "--sample-objects", type=int, default=5, metavar="N",
        help="objects to attempt to read per bucket (default: 5)",
    )
    depth.add_argument(
        "--fetch-samples", action="store_true",
        help="download the first bytes of sampled objects and scan them for credential "
             "material, so the report can show what the exposure is actually worth",
    )
    depth.add_argument(
        "--test-write", action="store_true",
        help="intrusive: attempt a real anonymous PUT of a canary object, verify it by "
             "reading it back, then delete it. Requires --authorized",
    )
    depth.add_argument(
        "--authorized", action="store_true",
        help="acknowledge that you are authorised to run intrusive probes on these targets",
    )
    depth.add_argument(
        "--max-resources", type=int, default=60, metavar="N",
        help="per service and region, how many resources get an individual follow-up API "
             "call during an account assessment (default: 60)",
    )

    account = parser.add_argument_group("credentialed account assessment")
    account.add_argument(
        "--assess-account", action="store_true",
        help="assess the whole AWS account the supplied credentials belong to: IAM privilege "
             "escalation paths, credential hygiene, EC2/RDS/Lambda/ECR/CodeBuild/KMS posture "
             "and audit logging",
    )
    account.add_argument(
        "--regions", metavar="LIST",
        help="comma-separated regions to assess (default: every region the account has "
             "opted into)",
    )
    account.add_argument(
        "--all-regions", action="store_true",
        help="do not cap the discovered region list",
    )

    exploit = parser.add_argument_group("request-forgery probe")
    exploit.add_argument(
        "--ssrf-url", metavar="URL",
        help="a URL containing the marker FUZZ where a server-side fetch happens, e.g. "
             "'https://app/preview?url=FUZZ'. Substitutes instance-metadata endpoints to test "
             "whether the forgery yields AWS credentials. Requires --authorized",
    )

    creds = parser.add_argument_group("aws credentials (optional)")
    creds.add_argument(
        "--profile", metavar="NAME",
        help="AWS profile to sign requests with, so exposure to any authenticated AWS "
             "principal can be distinguished from fully public exposure",
    )
    creds.add_argument(
        "--no-env-credentials", action="store_true",
        help="ignore AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY in the environment",
    )

    network = parser.add_argument_group("network")
    network.add_argument("--threads", type=int, default=8, metavar="N",
                         help="targets to scan in parallel (default: 8)")
    network.add_argument("--timeout", type=float, default=12.0, metavar="SEC",
                         help="per-request timeout (default: 12)")
    network.add_argument("--retries", type=int, default=2, metavar="N",
                         help="retries for throttling and transport errors (default: 2)")
    network.add_argument("--rate-limit", type=float, default=12.0, metavar="RPS",
                         help="max requests per second per host (default: 12, 0 disables)")
    network.add_argument("--proxy", metavar="URL", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080")
    network.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    network.add_argument("--user-agent", default=DEFAULT_USER_AGENT, metavar="UA")

    output = parser.add_argument_group("output")
    output.add_argument(
        "--html", dest="html_file", metavar="FILE",
        help="write the self-contained HTML report to this file",
    )
    output.add_argument(
        "-o", "--output-dir", metavar="DIR",
        help="write report.html into this directory",
    )
    output.add_argument(
        "--include-probable", action="store_true",
        help="also report findings rated PROBABLE (default: CONFIRMED only)",
    )
    output.add_argument("--no-coverage", action="store_true",
                        help="omit the test-coverage table from console output")
    output.add_argument("-q", "--quiet", action="store_true", help="suppress console findings output")
    output.add_argument(
        "--fail-on", default="LOW",
        choices=[severity.value for severity in Severity],
        help="minimum severity that makes the exit code 1 (default: LOW)",
    )
    output.add_argument("--version", action="version", version=f"AWSProbe {__version__}")
    return parser


def _read_list(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return [line for line in handle.read().splitlines()]


def _collect_inputs(args: argparse.Namespace) -> List[str]:
    """Gather addresses from arguments, a list file and, when asked, stdin.

    stdin is only read when nothing else supplied a target and no mode flag
    provides its own. Reading it unconditionally whenever stdin is not a
    terminal makes the tool hang forever in any non-interactive context that
    leaves an empty pipe open - CI runners and process wrappers do exactly that.
    """
    values: List[str] = [value for value in args.targets if value != "-"]
    values.extend(args.target)
    if args.list_file:
        values.extend(_read_list(args.list_file))

    explicit_stdin = args.stdin or "-" in args.targets
    supplies_own_target = args.assess_account or args.ssrf_url
    if explicit_stdin or (not values and not supplies_own_target and not sys.stdin.isatty()):
        values.extend(sys.stdin.read().splitlines())
    return values


def _resolve_credentials(args: argparse.Namespace) -> Optional[Credentials]:
    if args.profile:
        return Credentials.from_profile(args.profile)
    if not args.no_env_credentials:
        return Credentials.from_environment()
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    raw_inputs = _collect_inputs(args)
    if not raw_inputs and not (args.assess_account or args.ssrf_url):
        parser.print_help()
        return 2

    targets = load_targets(raw_inputs)
    if args.assess_account and not any(t.kind is TargetKind.AWS_ACCOUNT for t in targets):
        targets.append(Target(raw="aws:account", kind=TargetKind.AWS_ACCOUNT, host="aws-account"))
    if args.ssrf_url:
        targets.append(
            Target(raw=args.ssrf_url, kind=TargetKind.SSRF_ENDPOINT, host="ssrf-endpoint")
        )
    if not targets:
        print("error: no usable AWS address found in the input", file=sys.stderr)
        return 2

    if args.test_write and not args.authorized:
        print(
            "error: --test-write performs a real write against the target and requires "
            "--authorized to confirm you have permission to do so",
            file=sys.stderr,
        )
        return 2

    credentials = _resolve_credentials(args)
    if args.profile and credentials is None:
        print(f"error: AWS profile '{args.profile}' has no usable credentials", file=sys.stderr)
        return 2

    if args.assess_account and credentials is None:
        print(
            "error: --assess-account needs AWS credentials; supply --profile NAME or set "
            "AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY",
            file=sys.stderr,
        )
        return 2

    if args.ssrf_url and not args.authorized:
        print(
            "error: --ssrf-url actively exploits the target to retrieve credentials and "
            "requires --authorized to confirm you have permission",
            file=sys.stderr,
        )
        return 2

    config = ScanConfig(
        max_keys=max(1, args.max_keys),
        sample_objects=max(1, args.sample_objects),
        fetch_samples=args.fetch_samples,
        test_write=args.test_write,
        authorized=args.authorized,
        extra_keys=list(args.key),
        assess_account=args.assess_account,
        regions=[r.strip() for r in (args.regions or "").split(",") if r.strip()],
        all_regions=args.all_regions,
        max_resources=max(1, args.max_resources),
        ssrf_url=args.ssrf_url,
    )

    client = HttpClient(
        timeout=args.timeout,
        retries=max(0, args.retries),
        rate_limit=args.rate_limit,
        proxy=args.proxy,
        user_agent=args.user_agent,
        verify_tls=not args.insecure,
        max_pool=max(8, args.threads * 4),
    )

    caller_account = caller_arn = None
    if credentials is not None:
        caller_account, caller_arn = caller_identity(client, credentials)
        if caller_arn is None:
            print(
                "warning: the supplied AWS credentials could not be verified with "
                "sts:GetCallerIdentity; signed probes may fail",
                file=sys.stderr,
            )

    if not args.quiet:
        print(f"[*] {AUTHORISATION_NOTICE}", file=sys.stderr)
        print(f"[*] Assessing {len(targets)} address(es)...", file=sys.stderr)
        if args.test_write:
            print(
                "[!] Intrusive write probing is enabled: a canary object will be "
                "written, verified and deleted on writable buckets.",
                file=sys.stderr,
            )

    progress = None
    if not args.quiet:
        state = {"done": 0}

        def progress(report) -> None:  # noqa: F811
            state["done"] += 1
            hits = len(report.findings)
            marker = "!" if hits else "+"
            print(
                f"[{marker}] ({state['done']}/{len(targets)}) {report.resource} - "
                f"{hits} finding(s)",
                file=sys.stderr,
            )

    try:
        result = scan(
            targets,
            config,
            client,
            credentials=credentials,
            caller_account=caller_account,
            caller_arn=caller_arn,
            threads=max(1, args.threads),
            on_complete=progress,
        )
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 2
    finally:
        client.close()

    threshold = Confidence.PROBABLE if args.include_probable else Confidence.CONFIRMED

    if not args.quiet:
        print("", file=sys.stderr)
        render_console(
            result,
            min_confidence=threshold,
            show_coverage=not args.no_coverage,
            version=__version__,
        )

    outputs = []
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        outputs.append(os.path.join(args.output_dir, "report.html"))
    if args.html_file:
        outputs.append(args.html_file)

    for path in outputs:
        content = render_html(result, threshold, version=__version__)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        # Reports describe how to reach the target and may quote sampled data.
        # Do not leave them world-readable on a shared host.
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if not args.quiet:
            print(f"[*] wrote {path}", file=sys.stderr)

    fail_rank = Severity(args.fail_on).rank
    triggered = [
        finding for finding in result.all_findings(threshold) if finding.severity.rank >= fail_rank
    ]
    return 1 if triggered else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
