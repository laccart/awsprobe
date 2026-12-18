"""Signed AWS API client covering the three AWS wire protocols, without boto3.

AWS services speak one of three dialects, and a scanner that wants to reach
IAM, EC2, Lambda, KMS, Cognito and the rest needs all of them:

* **Query/XML** - IAM, STS, EC2, RDS, SNS, SQS, Redshift, ELB. Form-encoded
  `Action=...` parameters, XML response.
* **JSON-RPC** - KMS, CloudTrail, Config, Secrets Manager, SSM, ECR, CodeBuild,
  DynamoDB, Cognito. An `X-Amz-Target` header selects the operation.
* **REST-JSON** - Lambda, GuardDuty, OpenSearch, API Gateway. The operation is
  the HTTP method plus path.

Every call is SigV4-signed with the standard library signer and returns the
parsed body together with the evidence record, so an authenticated finding is
backed by the same auditable request/response chain as an anonymous one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from .evidence import Evidence
from .http import HttpClient
from .sigv4 import Credentials, sign_request

# Services whose endpoint is global and always signed against us-east-1.
GLOBAL_SERVICES = {
    "iam": "iam.amazonaws.com",
    "sts": "sts.amazonaws.com",
    "organizations": "organizations.us-east-1.amazonaws.com",
    "cloudfront": "cloudfront.amazonaws.com",
    "route53": "route53.amazonaws.com",
}

# Non-obvious hostnames.
HOST_OVERRIDES = {
    "ecr": "api.ecr.{region}.amazonaws.com",
    "elbv2": "elasticloadbalancing.{region}.amazonaws.com",
    "elb": "elasticloadbalancing.{region}.amazonaws.com",
    "opensearch": "es.{region}.amazonaws.com",
}

# Signing names that differ from the endpoint prefix.
SIGNING_NAMES = {
    "elbv2": "elasticloadbalancing",
    "elb": "elasticloadbalancing",
    "opensearch": "es",
    "ecr": "ecr",
}

JSON_RPC_TARGETS = {
    "kms": ("TrentService", "1.1"),
    "cloudtrail": ("com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101", "1.1"),
    "config": ("StarlingDoveService", "1.1"),
    "secretsmanager": ("secretsmanager", "1.1"),
    "ssm": ("AmazonSSM", "1.1"),
    "ecr": ("AmazonEC2ContainerRegistry_V20150921", "1.1"),
    "codebuild": ("CodeBuild_20161006", "1.1"),
    "dynamodb": ("DynamoDB_20120810", "1.0"),
    "cognito-identity": ("AWSCognitoIdentityService", "1.1"),
    "cognito-idp": ("AWSCognitoIdentityProviderService", "1.1"),
    "sso-admin": ("SWBExternalService", "1.1"),
}

API_VERSIONS = {
    "iam": "2010-05-08",
    "sts": "2011-06-15",
    "ec2": "2016-11-15",
    "rds": "2014-10-31",
    "sns": "2010-03-31",
    "sqs": "2012-11-05",
    "redshift": "2012-12-01",
    "elbv2": "2015-12-01",
    "elb": "2012-06-01",
    "cloudfront": "2020-05-31",
}

# Error codes that mean "your identity is not allowed to ask", as opposed to a
# genuine absence of the resource. They are recorded, never reported as a clean
# result, so a permission gap never masquerades as a passing check.
ACCESS_ERRORS = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "NotAuthorized",
    "NotAuthorizedException",
    "Client.UnauthorizedOperation",
    "OptInRequired",
    "SubscriptionRequiredException",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "ExpiredToken",
    "ExpiredTokenException",
}


@dataclass
class ApiResult:
    """One AWS API call: parsed body, error classification and evidence."""

    service: str
    action: str
    region: str
    status: Optional[int] = None
    data: Any = None
    error_code: Optional[str] = None
    error_message: str = ""
    evidence: Optional[Evidence] = None

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and not self.error_code

    @property
    def denied(self) -> bool:
        return self.error_code in ACCESS_ERRORS

    def describe_failure(self) -> str:
        if self.ok:
            return ""
        if self.error_code:
            return f"{self.action} -> {self.error_code}: {self.error_message}".strip()
        return f"{self.action} -> HTTP {self.status}"


def endpoint_host(service: str, region: str) -> str:
    if service in GLOBAL_SERVICES:
        return GLOBAL_SERVICES[service]
    if service in HOST_OVERRIDES:
        return HOST_OVERRIDES[service].format(region=region)
    return f"{service}.{region}.amazonaws.com"


def signing_region(service: str, region: str) -> str:
    return "us-east-1" if service in GLOBAL_SERVICES else region


def signing_name(service: str) -> str:
    return SIGNING_NAMES.get(service, service)


# ---------------------------------------------------------------------------
# XML helpers for the query protocol
# ---------------------------------------------------------------------------


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def xml_to_dict(element) -> Any:
    """Convert an AWS XML response element into plain Python structures.

    Repeated `<member>` elements become lists, which is how every AWS query-API
    collection is shaped.
    """
    children = list(element)
    if not children:
        return (element.text or "").strip()

    result: Dict[str, Any] = {}
    members: List[Any] = []
    for child in children:
        tag = _strip_ns(child.tag)
        value = xml_to_dict(child)
        if tag == "member" or tag == "item":
            members.append(value)
            continue
        if tag in result:
            if not isinstance(result[tag], list):
                result[tag] = [result[tag]]
            result[tag].append(value)
        else:
            result[tag] = value
    if members:
        if not result:
            return members
        result["member"] = members
    return result


def parse_query_response(body: str) -> Tuple[Any, Optional[str], str]:
    """Return (data, error_code, error_message) for a query-protocol response."""
    import xml.etree.ElementTree as ElementTree

    if not body.strip():
        return {}, None, ""
    try:
        root = ElementTree.fromstring(body.encode("utf-8", "replace"))
    except ElementTree.ParseError as exc:
        return {}, "MalformedResponse", str(exc)

    data = xml_to_dict(root)
    if isinstance(data, dict):
        # Error shapes: <ErrorResponse><Error><Code>..  and  <Response><Errors><Error>..
        error = data.get("Error")
        if isinstance(error, list):
            error = error[0]
        if isinstance(error, dict) and error.get("Code"):
            return data, error["Code"], error.get("Message", "")
        errors = data.get("Errors")
        if isinstance(errors, dict) and isinstance(errors.get("Error"), dict):
            inner = errors["Error"]
            return data, inner.get("Code"), inner.get("Message", "")
    return data, None, ""


def unwrap(data: Any, *path: str) -> Any:
    """Walk a nested response safely, returning None on any missing step."""
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def as_list(value: Any) -> List[Any]:
    """AWS collapses single-element collections; normalise them back to a list."""
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    return [value]


# ---------------------------------------------------------------------------
# client
# ---------------------------------------------------------------------------


class AwsApi:
    def __init__(self, client: HttpClient, credentials: Credentials) -> None:
        self.client = client
        self.credentials = credentials
        self.calls: List[ApiResult] = []

    def _send(
        self,
        service: str,
        region: str,
        action: str,
        method: str,
        url: str,
        headers: Dict[str, str],
        payload: bytes,
    ) -> ApiResult:
        signed = sign_request(
            self.credentials,
            method,
            url,
            signing_region(service, region),
            signing_name(service),
            headers=dict(headers),
            payload=payload,
        )
        http = self.client.request(
            method, url, f"{service}:{action}", headers=signed, data=payload or None
        )
        result = ApiResult(
            service=service, action=action, region=region,
            status=http.status, evidence=http.evidence,
        )
        if not http.ok:
            result.error_code = "TransportError"
            result.error_message = http.evidence.error or "request failed"
            self.calls.append(result)
            return result

        body = http.text or ""
        content_type = http.header("Content-Type", "")
        if body.lstrip().startswith("{") or "json" in content_type:
            try:
                parsed = json.loads(body) if body.strip() else {}
            except ValueError:
                parsed = {}
            result.data = parsed
            if isinstance(parsed, dict):
                code = parsed.get("__type") or parsed.get("code") or parsed.get("Code")
                if code and result.status and result.status >= 400:
                    result.error_code = str(code).split("#")[-1]
                    result.error_message = str(
                        parsed.get("message") or parsed.get("Message") or ""
                    )
            if result.status and result.status >= 400 and not result.error_code:
                header_type = http.header("x-amzn-ErrorType", "")
                result.error_code = header_type.split(":")[0] or f"HTTP{result.status}"
        else:
            data, code, message = parse_query_response(body)
            result.data = data
            result.error_code = code
            result.error_message = message
            if result.status and result.status >= 400 and not result.error_code:
                result.error_code = f"HTTP{result.status}"

        self.calls.append(result)
        return result

    def query(
        self,
        service: str,
        region: str,
        action: str,
        params: Optional[Dict[str, str]] = None,
        version: Optional[str] = None,
    ) -> ApiResult:
        """Query/XML protocol (IAM, STS, EC2, RDS, SNS, SQS, Redshift, ELB)."""
        body_params = {
            "Action": action,
            "Version": version or API_VERSIONS.get(service, "2016-11-15"),
        }
        body_params.update({k: str(v) for k, v in (params or {}).items()})
        payload = urlencode(body_params).encode()
        url = f"https://{endpoint_host(service, region)}/"
        headers = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
        return self._send(service, region, action, "POST", url, headers, payload)

    def json_rpc(
        self,
        service: str,
        region: str,
        operation: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> ApiResult:
        """JSON-RPC protocol selected by the X-Amz-Target header."""
        prefix, json_version = JSON_RPC_TARGETS.get(service, (service, "1.1"))
        body = json.dumps(payload or {}).encode()
        url = f"https://{endpoint_host(service, region)}/"
        headers = {
            "Content-Type": f"application/x-amz-json-{json_version}",
            "X-Amz-Target": f"{prefix}.{operation}",
        }
        return self._send(service, region, operation, "POST", url, headers, body)

    def rest(
        self,
        service: str,
        region: str,
        method: str,
        path: str,
        action: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        host: Optional[str] = None,
    ) -> ApiResult:
        """REST-JSON protocol (Lambda, GuardDuty, OpenSearch, API Gateway).

        `host` overrides the derived endpoint for the services that are
        addressed per account, such as s3control. It is passed per call rather
        than written into the module-level host table, which would be a data
        race between the region workers.
        """
        body = json.dumps(payload).encode() if payload is not None else b""
        url = f"https://{host or endpoint_host(service, region)}{path}"
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        return self._send(service, region, action or path, method, url, headers, body)

    # -- pagination ---------------------------------------------------------

    def paginate_query(
        self,
        service: str,
        region: str,
        action: str,
        collection: Tuple[str, ...],
        params: Optional[Dict[str, str]] = None,
        marker_field: str = "Marker",
        token_field: str = "Marker",
        truncated_field: str = "IsTruncated",
        max_pages: int = 10,
    ) -> Tuple[List[Any], Optional[ApiResult]]:
        """Follow query-protocol pagination and return the flattened collection.

        The second element is the first failing result, or None if every page
        was retrieved - callers must distinguish "empty" from "not allowed".
        """
        items: List[Any] = []
        request_params = dict(params or {})
        last: Optional[ApiResult] = None
        for _ in range(max_pages):
            result = self.query(service, region, action, request_params)
            last = result
            if not result.ok:
                return items, result
            page = unwrap(result.data, *collection)
            items.extend(as_list(page))
            truncated = unwrap(result.data, *collection[:-1], truncated_field) if collection else None
            marker = unwrap(result.data, collection[0], token_field) if collection else None
            if marker is None:
                marker = unwrap(result.data, token_field)
            if str(truncated).lower() != "true" or not marker:
                break
            request_params[marker_field] = marker
        return items, None

    def paginate_json(
        self,
        service: str,
        region: str,
        operation: str,
        collection: str,
        payload: Optional[Dict[str, Any]] = None,
        token_field: str = "NextToken",
        max_pages: int = 10,
    ) -> Tuple[List[Any], Optional[ApiResult]]:
        items: List[Any] = []
        body = dict(payload or {})
        for _ in range(max_pages):
            result = self.json_rpc(service, region, operation, body)
            if not result.ok:
                return items, result
            data = result.data if isinstance(result.data, dict) else {}
            items.extend(as_list(data.get(collection)))
            token = data.get(token_field)
            if not token:
                break
            body[token_field] = token
        return items, None

    def enabled_regions(self, fallback: str = "us-east-1") -> Tuple[List[str], Optional[ApiResult]]:
        """Regions this account has opted into, so scans do not waste calls."""
        result = self.query("ec2", fallback, "DescribeRegions", {"AllRegions": "false"})
        if not result.ok:
            return [fallback], result
        regions = []
        for entry in as_list(unwrap(result.data, "regionInfo")):
            if isinstance(entry, dict) and entry.get("regionName"):
                regions.append(entry["regionName"])
            elif isinstance(entry, list):
                for item in entry:
                    if isinstance(item, dict) and item.get("regionName"):
                        regions.append(item["regionName"])
        return (sorted(set(regions)) or [fallback]), None


def policy_documents_are_wildcard(document: Any) -> List[str]:
    """Return the actions a policy grants to everyone (`Principal: "*"`).

    Used for resource policies on S3, KMS, SNS, SQS, Lambda, ECR and Secrets
    Manager. A statement only counts when the wildcard principal is not fenced
    in by a condition, because an unconditional wildcard is the actual finding
    and a conditioned one usually is not.
    """
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (ValueError, TypeError):
            return []
    if not isinstance(document, dict):
        return []

    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    exposed: List[str] = []
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        wildcard = principal == "*"
        if isinstance(principal, dict):
            for value in principal.values():
                if value == "*" or (isinstance(value, list) and "*" in value):
                    wildcard = True
        if not wildcard:
            continue
        if statement.get("Condition"):
            # A condition (SourceArn, SourceAccount, aws:PrincipalOrgID ...) is
            # normally what makes a wildcard principal safe. Not reported.
            continue
        actions = statement.get("Action", [])
        exposed.extend(as_list(actions))
    return sorted({str(action) for action in exposed})


def url_path_quote(value: str) -> str:
    return quote(value, safe="")
