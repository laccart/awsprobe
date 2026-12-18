"""Signals that turn "a bucket is public" into "what the exposure is worth".

Two independent layers:

* Filename intelligence -- what an object name implies, scored by how reliably
  that name maps to secret material.
* Content intelligence -- high-precision secret regexes applied to sampled
  object bytes. These are deliberately narrow (fixed prefixes, known lengths)
  because a loose secret regex is the single largest source of false positives
  in this class of tooling.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class FilenameSignal:
    name: str
    pattern: re.Pattern
    weight: int  # 3 = credential material, 2 = internal data, 1 = weak signal
    description: str


def _compile(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I)


FILENAME_SIGNALS: Tuple[FilenameSignal, ...] = (
    FilenameSignal(
        "aws-credentials",
        _compile(r"(^|/)(\.aws/)?credentials$|(^|/)\.s3cfg$|(^|/)\.boto$"),
        3,
        "AWS credential file",
    ),
    FilenameSignal(
        "dotenv",
        _compile(r"(^|/)\.env(\.[a-z0-9_.-]+)?$"),
        3,
        "environment file, routinely holds API keys and database passwords",
    ),
    FilenameSignal(
        "private-key",
        _compile(r"\.(pem|key|pfx|p12|ppk|jks|keystore|p8|asc|gpg)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$"),
        3,
        "private key or keystore material",
    ),
    FilenameSignal(
        "terraform-state",
        _compile(r"\.tfstate(\.backup)?$|\.tfvars$"),
        3,
        "Terraform state or variables, commonly contains plaintext secrets",
    ),
    FilenameSignal(
        "cloud-service-account",
        _compile(r"(service[-_]?account|firebase-adminsdk|client_secret)[a-z0-9_.-]*\.json$"),
        3,
        "cloud service-account key file",
    ),
    FilenameSignal(
        "app-config",
        _compile(
            r"(^|/)(wp-config\.php|config\.php|settings\.py|local_settings\.py|"
            r"application(-[a-z]+)?\.(yml|yaml|properties)|appsettings(\.[a-z]+)?\.json|"
            r"web\.config|database\.yml|secrets\.ya?ml)$"
        ),
        3,
        "application configuration file with embedded credentials",
    ),
    FilenameSignal(
        "package-auth",
        _compile(r"(^|/)\.(npmrc|pypirc|netrc|dockercfg|git-credentials)$|(^|/)\.docker/config\.json$"),
        3,
        "package or registry authentication file",
    ),
    FilenameSignal(
        "vcs-metadata",
        _compile(r"(^|/)\.git/(config|HEAD|index)$|(^|/)\.svn/|(^|/)\.git/"),
        3,
        "version control metadata, can expose full source history",
    ),
    FilenameSignal(
        "kubeconfig",
        _compile(r"(^|/)(kubeconfig|\.kube/config)$|\.kubeconfig$"),
        3,
        "Kubernetes cluster credentials",
    ),
    FilenameSignal(
        "htpasswd",
        _compile(r"(^|/)\.?htpasswd$|(^|/)(shadow|passwd)$"),
        3,
        "password hash file",
    ),
    FilenameSignal(
        "database-dump",
        _compile(r"\.(sql|sql\.gz|sql\.bz2|dump|bson|mdb|sqlite3?|db)$|(^|/)dump[-_.]"),
        2,
        "database dump",
    ),
    FilenameSignal(
        "backup-archive",
        _compile(r"(backup|bak|dump|export|snapshot|archive)[a-z0-9_.-]*\.(zip|tar|tar\.gz|tgz|gz|7z|rar)$"),
        2,
        "backup archive",
    ),
    FilenameSignal(
        "personal-data",
        _compile(
            r"(customer|user|employee|payroll|invoice|payment|passport|kyc|"
            r"patient|medical|salary|ssn|tckn|contract)[a-z0-9_.-]*\.(csv|xlsx?|json|pdf|txt)$"
        ),
        2,
        "file name indicates personal or financial records",
    ),
    FilenameSignal(
        "internal-document",
        _compile(r"(internal|confidential|private|restricted|secret|gizli)[a-z0-9_.-]*\.(pdf|docx?|xlsx?|pptx?)$"),
        2,
        "document marked internal or confidential",
    ),
    FilenameSignal(
        "source-archive",
        _compile(r"\.(war|jar|apk|ipa|pyc|map)$|source[a-z0-9_.-]*\.zip$"),
        1,
        "source or build artifact",
    ),
    FilenameSignal(
        "log-file",
        _compile(r"\.log(\.\d+)?$|\.log\.gz$|(^|/)logs?/"),
        1,
        "log file, may leak tokens and internal hostnames",
    ),
    FilenameSignal(
        "vpn-profile",
        _compile(r"\.(ovpn|mobileconfig|rdp)$"),
        2,
        "remote access profile",
    ),
    FilenameSignal(
        "ci-config",
        _compile(r"(^|/)(\.github/workflows/|\.gitlab-ci\.yml$|buildspec\.ya?ml$|Jenkinsfile$)"),
        2,
        "CI/CD pipeline definition, a supply-chain relevant file",
    ),
)

# Extensions that are almost always intentionally public. Their presence must
# not inflate impact, otherwise every marketing CDN bucket looks critical.
BENIGN_EXTENSIONS = frozenset(
    """
    .css .js .mjs .png .jpg .jpeg .gif .webp .svg .ico .woff .woff2 .ttf .eot
    .mp4 .webm .mp3 .ogg .avif .html .htm .txt .xml .json .map .md
    """.split()
)


@dataclass(frozen=True)
class SecretPattern:
    name: str
    pattern: re.Pattern
    description: str


# Deliberately anchored, fixed-prefix patterns only. Anything that would match
# a generic hex or base64 blob is excluded by design.
SECRET_PATTERNS: Tuple[SecretPattern, ...] = (
    SecretPattern(
        "aws-access-key-id",
        re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"),
        "AWS access key ID",
    ),
    SecretPattern(
        "aws-secret-access-key",
        re.compile(
            r"(?i)aws_?secret_?access_?key[\"'\s:=]{1,10}([A-Za-z0-9/+=]{40})\b"
        ),
        "AWS secret access key assigned to a recognised variable name",
    ),
    SecretPattern(
        "private-key-block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "PEM private key block",
    ),
    SecretPattern(
        "github-token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        "GitHub personal access or app token",
    ),
    SecretPattern(
        "slack-token",
        re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,72})\b"),
        "Slack API token",
    ),
    SecretPattern(
        "stripe-key",
        re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,247})\b"),
        "Stripe secret key",
    ),
    SecretPattern(
        "google-api-key",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "Google API key",
    ),
    SecretPattern(
        "openai-key",
        re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,200})\b"),
        "OpenAI API key",
    ),
    SecretPattern(
        "anthropic-key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{40,200})\b"),
        "Anthropic API key",
    ),
    SecretPattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JSON Web Token",
    ),
    SecretPattern(
        "db-connection-string",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://"
            r"[^\s:@/\"']{1,64}:[^\s:@/\"']{1,128}@[^\s/\"']{3,255}"
        ),
        "database connection string with an embedded password",
    ),
    SecretPattern(
        "twilio-key",
        re.compile(r"\b(SK[0-9a-fA-F]{32})\b"),
        "Twilio API key SID",
    ),
    SecretPattern(
        "sendgrid-key",
        re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        "SendGrid API key",
    ),
    SecretPattern(
        "npm-token",
        re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        "npm access token",
    ),
    SecretPattern(
        "private-rsa-ssh",
        re.compile(r"ssh-rsa AAAA[0-9A-Za-z+/]{100,}"),
        "SSH public key (context signal only)",
    ),
)

# Values that appear inside AWS SDK docs, sample code and test fixtures. A hit
# on one of these is a documentation artefact, not a leaked credential.
KNOWN_EXAMPLE_SECRETS = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIDEXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        "AIzaSyDOCKEXAMPLEEXAMPLEEXAMPLEEXAMPLE",
    }
)

_EXAMPLE_HINT = re.compile(r"(?i)example|sample|dummy|placeholder|redacted|xxxxx|your[-_]?key")


@dataclass
class FilenameMatch:
    key: str
    signal: str
    weight: int
    description: str


@dataclass
class SecretMatch:
    key: str
    name: str
    description: str
    excerpt: str


def classify_keys(keys: List[str]) -> List[FilenameMatch]:
    """Map object keys to the sensitivity signals they trigger."""
    matches: List[FilenameMatch] = []
    for key in keys:
        for signal in FILENAME_SIGNALS:
            if signal.pattern.search(key):
                matches.append(FilenameMatch(key, signal.name, signal.weight, signal.description))
                break
    return matches


def is_benign_key(key: str) -> bool:
    lowered = key.lower().split("?")[0]
    return any(lowered.endswith(extension) for extension in BENIGN_EXTENSIONS)


def benign_ratio(keys: List[str]) -> float:
    if not keys:
        return 0.0
    return sum(1 for key in keys if is_benign_key(key)) / len(keys)


def _redact(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***"
    return value[:6] + "..." + value[-4:]


def scan_content(key: str, content: str) -> List[SecretMatch]:
    """Run the high-precision secret patterns over one sampled object."""
    matches: List[SecretMatch] = []
    seen = set()
    for pattern in SECRET_PATTERNS:
        for raw in pattern.pattern.finditer(content):
            value = raw.group(1) if raw.groups() else raw.group(0)
            if value in KNOWN_EXAMPLE_SECRETS:
                continue
            # Reject hits sitting inside an obvious placeholder context.
            window = content[max(0, raw.start() - 60) : raw.end() + 60]
            if _EXAMPLE_HINT.search(window) and pattern.name != "private-key-block":
                continue
            if (pattern.name, value) in seen:
                continue
            seen.add((pattern.name, value))
            matches.append(
                SecretMatch(key, pattern.name, pattern.description, _redact(value))
            )
            break  # one representative hit per pattern per object is enough
    return matches


def redact_secrets(text: str) -> Tuple[str, List[str]]:
    """Replace credential material in `text` with a marker naming what it was.

    Applied to every response body before it is stored as evidence. Without
    this, a tool that carefully redacts secrets in its finding text would still
    write the same secrets verbatim into the evidence block of the JSON,
    Markdown and HTML reports - files that then get emailed, committed to a
    ticket, or shared with people who should not hold production credentials.
    """
    if not text:
        return text, []

    replacements: List[Tuple[int, int, str, str]] = []
    for pattern in SECRET_PATTERNS:
        for match in pattern.pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            if not value or value in KNOWN_EXAMPLE_SECRETS:
                continue
            start = text.find(value, match.start())
            if start == -1:
                continue
            replacements.append((start, start + len(value), pattern.name, value))

    if not replacements:
        return text, []

    # Apply right-to-left so earlier offsets stay valid, skipping overlaps.
    replacements.sort(key=lambda item: item[0], reverse=True)
    redacted = text
    found: List[str] = []
    last_start = len(text) + 1
    for start, end, name, value in replacements:
        if end > last_start:
            continue
        redacted = f"{redacted[:start]}[{name} redacted by AWSProbe]{redacted[end:]}"
        found.append(name)
        last_start = start
    return redacted, sorted(set(found))


def exposure_profile(keys: List[str]) -> Dict[str, object]:
    """Summarise what a set of exposed object keys means for impact scoring."""
    filename_matches = classify_keys(keys)
    top_weight = max((match.weight for match in filename_matches), default=0)
    return {
        "object_sample": len(keys),
        "filename_matches": filename_matches,
        "max_filename_weight": top_weight,
        "benign_ratio": round(benign_ratio(keys), 3),
        "looks_like_public_asset_store": benign_ratio(keys) >= 0.9 and top_weight == 0,
    }


def describe_signal(name: str) -> Optional[str]:
    for signal in FILENAME_SIGNALS:
        if signal.name == name:
            return signal.description
    return None
