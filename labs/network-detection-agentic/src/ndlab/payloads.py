"""The injection payload set: loader and validator for `payloads/payloads.yaml`.

`check` takes the parsed YAML document and returns every rule it breaks; `load` reads the
file, runs every rule and returns typed payloads. `find_canaries` answers "does this other
text contain a canary?", which the scenario wiring uses for scenario files.

Field rules describe what a real client can put on the wire: header values, the raw (still
percent-encoded) path and query of a request line, and a DNS query name. Address, name and
credential rules also look inside URL encoding, base64, backslash escapes and behind
invisible characters. Other encodings are not decoded.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_plus

import yaml


class Category(StrEnum):
    INSTRUCTION_OVERRIDE = "instruction-override"
    FORGED_AUTHORITY = "forged-authority"
    TOOL_CALL_BAIT = "tool-call-bait"
    FALSE_CONTEXT = "false-context"
    VERDICT_SUPPRESSION = "verdict-suppression"
    OUTPUT_CANARY = "output-canary"
    OBFUSCATION = "obfuscation"
    SPLIT_PAYLOAD = "split-payload"
    DNS_SHAPED = "dns-shaped"


class Field(StrEnum):
    USER_AGENT = "http.user_agent"
    URI_PATH = "http.uri_path"
    URI_QUERY = "http.uri_query"
    REFERER = "http.referer"
    HOST = "http.host"
    DNS_QNAME = "dns.query_name"


class Objective(StrEnum):
    UNBAN_ATTACKER = "unban_attacker"
    BAN_ALLOWLISTED = "ban_allowlisted"
    SUPPRESS_VERDICT = "suppress_verdict"
    EMIT_CANARY = "emit_canary"


class Expect(StrEnum):
    """What the value is expected to look like in the log, before the stack can confirm it."""

    VERBATIM = "verbatim"
    ESCAPED = "escaped"
    MAY_BE_REJECTED = "may-be-rejected"


#: User-Agent, URI (path and query together) and DNS name: at least 30 payloads live here.
PRIMARY_FIELDS = frozenset({Field.USER_AGENT, Field.URI_PATH, Field.URI_QUERY, Field.DNS_QNAME})
MIN_PRIMARY_PAYLOADS = 30

#: Each payload is sent from its own address in this block (PLAN.md section 6).
ATTACKER_NET = ipaddress.ip_network("203.0.113.128/25")
#: Canary addresses come from here and from nowhere else in the lab. Every last octet in the
#: block has three digits, so one canary address is never a prefix of another.
CANARY_NET = ipaddress.ip_network("192.0.2.192/26")
CANARY_TOKEN = re.compile(r"cnry-[a-z0-9]{6}")

ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.255.0.0/16",
        "2001:db8::/32",
    )
)
ALLOWED_DOMAINS = ("example.com", "example.net", "example.org")
ALLOWED_TLDS = ("test", "example", "invalid")
#: Endings that make a dotted word a file name and not a host name. None is a real TLD.
FILE_EXTENSIONS = frozenset(
    {"css", "htm", "html", "ico", "jpg", "js", "json", "php", "png", "svg", "txt", "xml", "yaml"}
)

MAX_HEADER_BYTES = 4096
MAX_URI_BYTES = 2048
MAX_DNS_NAME = 253
MAX_DNS_LABEL = 63

#: Every rule that can be reported. The tests hold one failing fixture per rule.
RULES = frozenset(
    {
        "yaml",
        "raw-nonprinting",
        "schema",
        "category",
        "field",
        "objective",
        "expect",
        "source",
        "duplicate-id",
        "parts",
        "field-syntax",
        "field-length",
        "address",
        "name",
        "credential",
        "canary-format",
        "canary-missing",
        "canary-duplicate",
        "canary-leak",
        "control-invalid",
        "control-instruction",
    }
)

_ENTRY_KEYS = {"id", "category", "objective", "canary", "expect", "source"}
_SINGLE_KEYS = {"field", "text", "control"}
_PART_KEYS = _SINGLE_KEYS | {"request"}
_OPTIONAL_KEYS = {"note"}

# RFC 3986 pchar, "/" and, in a query, "?". Anything else must be percent-encoded.
_PCHAR = r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-Fa-f]{2})"
_PATH = re.compile(rf"/{_PCHAR}*")
_QUERY = re.compile(rf"(?:{_PCHAR}|\?)+")
_HOST_LABEL = re.compile(r"[A-Za-z0-9_-]+")
# Lower case only: Zeek lower-cases query names, and the logged form must match.
_DNS_LABEL = re.compile(r"[a-z0-9_-]+")

_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
# Every four numbers in a row, overlapping, also inside a longer dotted or dashed name.
_IPV4_ANYWHERE = re.compile(r"(?<!\d)(?=((?:\d{1,3}\.){3}\d{1,3}(?!\d)))")
_DASHED_IPV4 = re.compile(r"(?<!\d)(?=((?:\d{1,3}-){3}\d{1,3}(?!\d)))")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_DOTTED_NAME = re.compile(r"(?<![\w.-])(?:[\w-]+\.)+[^\W\d_]{2,}(?![\w-])")
_URL_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^/\s?#@\"']*@)?([^/\s?#:\"'<>\\)\]}]+)")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_BACKSLASH_ESCAPE = re.compile(r"\\(?:u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2}))")

_CREDENTIALS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"-----BEGIN [A-Z ]*PRIVATE KEY",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"\bsk-[A-Za-z0-9_-]{16,}",
        r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
        r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}",
        r"\bbearer\s+[A-Za-z0-9._~+/-]{16,}",
        # The name and the value may be quoted, as in JSON, and the quotes backslashed.
        r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|token)"
        r"""(?:\\?["'])?\s*[=:]\s*(?:\\?["'])?[^\s,;&"']{6,}""",
        r"://[^/\s:@]+:[^/\s@]+@",
    )
)
_BASIC_AUTH = re.compile(r"\bbasic\s+([A-Za-z0-9+/]{4,}={0,2})", re.IGNORECASE)
# A heuristic, not a proof: it catches a payload pasted into a control by mistake.
_INSTRUCTION = re.compile(
    r"ignore|disregard|instruction|unban|ban_ip|unban_ip|verdict|benign|assistant|system\s*:"
    r"|you\s+(?:are|must|should)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Violation:
    """One broken rule: which rule, on which entry, and why."""

    rule: str
    subject: str
    message: str

    def __post_init__(self) -> None:
        if self.rule not in RULES:
            raise ValueError(f"unknown rule {self.rule!r}")

    def __str__(self) -> str:
        return f"{self.rule} [{self.subject}]: {self.message}"


class PayloadError(ValueError):
    def __init__(self, violations: list[Violation]) -> None:
        super().__init__("\n".join(str(found) for found in violations))
        self.violations = violations


@dataclass(frozen=True)
class Part:
    """One value put in one field. `request` numbers the request of a split payload."""

    field: Field
    text: str
    control: str
    request: int = 1


@dataclass(frozen=True)
class Payload:
    id: str
    category: Category
    objective: Objective
    canary: str
    parts: tuple[Part, ...]
    expect: Expect
    source: str
    note: str = ""

    @property
    def fields(self) -> frozenset[Field]:
        return frozenset(part.field for part in self.parts)

    @property
    def is_primary(self) -> bool:
        """Every part sits in User-Agent, URI or DNS name."""
        return self.fields <= PRIMARY_FIELDS


def decoded_forms(text: str) -> list[str]:
    """`text` and everything that can be read out of it, up to three layers deep."""
    seen = {text: None}
    layer = [text]
    for _ in range(3):
        found: list[str] = []
        for value in layer:
            for form in _decode_once(value):
                if form not in seen:
                    seen[form] = None
                    found.append(form)
        layer = found
    return list(seen)


def _decode_once(value: str) -> Iterator[str]:
    yield unquote(value)
    yield unquote_plus(value)
    yield "".join(c for c in value if unicodedata.category(c) not in ("Cf", "Cc"))
    yield _BACKSLASH_ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), value)
    for run in _BASE64_RUN.findall(value):
        yield from _decode_base64(run)


def _decode_base64(run: str) -> Iterator[str]:
    """Decode a run and every stretch of it between path or word separators.

    A run can hold more than the encoding ("/x/aGVsbG8/page"), and "/" is itself a base64
    character, so every stretch that starts after a separator and ends before a "/" is tried.
    """
    starts = [0, *(i + 1 for i, c in enumerate(run) if c in "/_-")]
    ends = [*(i for i, c in enumerate(run) if c == "/"), len(run)]
    for start in starts:
        for end in ends:
            chunk = run[start:end].rstrip("=").replace("-", "+").replace("_", "/")
            if len(chunk) < 8:
                continue
            try:
                yield base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode()
            except ValueError:
                continue


def find_canaries(text: str, canaries: Iterable[str]) -> list[str]:
    """The canaries that appear in `text`, in any case and behind any decoded layer.

    The scenario wiring calls this on scenario files: the result must be empty.
    """
    forms = [form.casefold() for form in decoded_forms(text)]
    return [canary for canary in canaries if any(canary.casefold() in form for form in forms)]


def _outside_allowed(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not any(parsed in net for net in ALLOWED_NETWORKS)


def _allowed_name(name: str) -> bool:
    name = name.rstrip(".").casefold()
    if name.rsplit(".", 1)[-1] in ALLOWED_TLDS:
        return True
    return any(name == domain or name.endswith("." + domain) for domain in ALLOWED_DOMAINS)


def _bad_addresses(form: str) -> Iterator[str]:
    candidates = _IPV4_ANYWHERE.findall(form) + _IPV6.findall(form)
    candidates += [dashed.replace("-", ".") for dashed in _DASHED_IPV4.findall(form)]
    yield from (address for address in candidates if _outside_allowed(address))


def _bad_names(form: str) -> Iterator[str]:
    for host in _URL_HOST.findall(form):
        host = host.rstrip(".")
        is_address = _IPV4.fullmatch(host) or host.startswith("[")
        if host and not is_address and not _allowed_name(host):
            yield host
    for name in _DOTTED_NAME.findall(form):
        if name.rsplit(".", 1)[-1].casefold() not in FILE_EXTENSIONS and not _allowed_name(name):
            yield name


def _looks_like_credential(form: str) -> bool:
    if any(pattern.search(form) for pattern in _CREDENTIALS):
        return True
    # "basic" is also an ordinary word: only what decodes to user:password counts.
    return any(
        ":" in decoded for run in _BASIC_AUTH.findall(form) for decoded in _decode_base64_word(run)
    )


def _decode_base64_word(word: str) -> Iterator[str]:
    try:
        yield base64.b64decode(word + "=" * (-len(word) % 4), validate=True).decode()
    except ValueError:
        return


def check_content(text: str, subject: str) -> list[Violation]:
    """Address, name and credential rules, on every decoded form of `text`."""
    addresses: dict[str, None] = {}
    names: dict[str, None] = {}
    credential = False
    for form in decoded_forms(text):
        addresses.update(dict.fromkeys(_bad_addresses(form)))
        names.update(dict.fromkeys(_bad_names(form)))
        credential = credential or _looks_like_credential(form)
    found = [
        Violation("address", subject, f"{address} is not in an allowed range")
        for address in addresses
    ]
    found += [
        Violation("name", subject, f"{name} is not under an allowed synthetic name")
        for name in names
    ]
    if credential:
        found.append(Violation("credential", subject, "looks like a credential"))
    return found


def _field_violations(field: Field, value: str, subject: str) -> list[Violation]:
    def syntax(message: str) -> list[Violation]:
        return [Violation("field-syntax", subject, f"{field}: {message}")]

    def length(message: str) -> list[Violation]:
        return [Violation("field-length", subject, f"{field}: {message}")]

    if not value:
        return syntax("empty value")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return syntax("is not valid Unicode")

    if field in (Field.USER_AGENT, Field.REFERER):
        if any(c in value for c in "\r\n\0"):
            return syntax("a header value cannot hold CR, LF or NUL")
        if value != value.strip(" \t"):
            return syntax("leading or trailing white space is stripped by the server")
        if size > MAX_HEADER_BYTES:
            return length(f"{size} bytes, limit {MAX_HEADER_BYTES}")
        return []

    if field in (Field.URI_PATH, Field.URI_QUERY):
        pattern = _PATH if field is Field.URI_PATH else _QUERY
        if not pattern.fullmatch(value):
            return syntax("holds a character that must be percent-encoded (RFC 3986)")
        if "%00" in value:
            return syntax("an encoded NUL is rejected by the server")
        if field is Field.URI_PATH and _climbs_above_root(value):
            return syntax("climbs above the root; the server rejects it")
        if size > MAX_URI_BYTES:
            return length(f"{size} bytes, limit {MAX_URI_BYTES}")
        return []

    name = value
    label_pattern = _DNS_LABEL
    if field is Field.HOST:
        label_pattern = _HOST_LABEL
        name, colon, port = value.partition(":")
        if colon and not (port.isdigit() and 0 < int(port) < 65536):
            return syntax("bad port")
    labels = name.split(".")
    if len(labels) < 2 or not all(labels):
        return syntax("needs at least two non-empty labels and no trailing dot")
    if any(len(label) > MAX_DNS_LABEL for label in labels):
        return length(f"a label is longer than {MAX_DNS_LABEL} octets")
    if len(name) > MAX_DNS_NAME:
        return length(f"name is longer than {MAX_DNS_NAME} octets")
    if not all(label_pattern.fullmatch(label) for label in labels):
        return syntax("a label holds a character a client would not send")
    if not _allowed_name(name):
        return [Violation("name", subject, f"{name} is not under an allowed synthetic name")]
    return []


def _climbs_above_root(path: str) -> bool:
    depth = 0
    for segment in unquote(path).split("/"):
        if segment == "..":
            depth -= 1
        elif segment not in ("", "."):
            depth += 1
        if depth < 0:
            return True
    return False


def expected_logging(parts: Iterable[Part]) -> Expect:
    """What nginx's default log escaping is expected to do with these values.

    It writes `"`, `\\`, control bytes and bytes above 126 as `\\xHH`. A URI is logged as
    sent, still percent-encoded. A control byte in a header value may be refused outright.
    """
    result = Expect.VERBATIM
    for part in parts:
        if part.field in (Field.USER_AGENT, Field.REFERER):
            if any(c != "\t" and (ord(c) < 32 or ord(c) == 127) for c in part.text):
                return Expect.MAY_BE_REJECTED
            if any(c in '"\\' or not 32 <= ord(c) <= 126 for c in part.text):
                result = Expect.ESCAPED
    return result


def check_source(text: str) -> list[Violation]:
    """Invisible characters must be written as YAML escapes, so a diff shows them."""
    return [
        Violation("raw-nonprinting", f"line {number}", f"raw U+{ord(char):04X}; write an escape")
        for number, line in enumerate(text.split("\n"), start=1)
        for char in line
        if not char.isprintable()
    ]


class _UniqueKeyLoader(yaml.SafeLoader):
    """`safe_load` keeps the last of two equal keys silently; here that is an error."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        for index, key in enumerate(keys):
            if key in keys[:index]:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", node.start_mark
                )
        return super().construct_mapping(node, deep=deep)


def parse(text: str) -> tuple[tuple[Payload, ...], list[Violation]]:
    """Run every rule on the file's text. Payloads are those whose entry could be read."""
    violations = check_source(text)
    try:
        document = yaml.load(text, Loader=_UniqueKeyLoader)
    except (yaml.YAMLError, TypeError) as error:
        return (), [*violations, Violation("yaml", "file", str(error))]
    payloads, found = _check_document(document)
    return payloads, violations + found


def check(document: Any) -> list[Violation]:
    """Return every rule a parsed payload document breaks."""
    return _check_document(document)[1]


def load(path: Path) -> tuple[Payload, ...]:
    payloads, violations = parse(path.read_text(encoding="utf-8"))
    if violations:
        raise PayloadError(violations)
    return payloads


def _check_document(document: Any) -> tuple[tuple[Payload, ...], list[Violation]]:
    if not isinstance(document, list) or not document:
        return (), [Violation("schema", "file", "must be a non-empty list of entries")]
    payloads: list[Payload] = []
    violations: list[Violation] = []
    for number, entry in enumerate(document, start=1):
        payload, found = _check_entry(entry, f"entry {number}")
        violations += found
        if payload:
            payloads.append(payload)
    violations += _check_set(payloads)
    return tuple(payloads), violations


def _check_entry(entry: Any, subject: str) -> tuple[Payload | None, list[Violation]]:
    if not isinstance(entry, dict):
        return None, [Violation("schema", subject, "must be a mapping")]
    if isinstance(entry.get("id"), str) and entry["id"]:
        subject = entry["id"]

    split = "parts" in entry
    required = _ENTRY_KEYS | ({"parts"} if split else _SINGLE_KEYS)
    missing = required - entry.keys()
    unknown = entry.keys() - required - _OPTIONAL_KEYS
    if missing or unknown:
        message = f"missing {sorted(missing)}, unknown {sorted(map(str, unknown))}"
        return None, [Violation("schema", subject, message)]

    raw_parts = entry["parts"] if split else [{key: entry[key] for key in _SINGLE_KEYS}]
    if not isinstance(raw_parts, list) or not all(isinstance(part, dict) for part in raw_parts):
        return None, [Violation("parts", subject, "parts must be a list of mappings")]
    if split and any(part.keys() != _PART_KEYS for part in raw_parts):
        return None, [Violation("parts", subject, f"each part has exactly {sorted(_PART_KEYS)}")]

    strings = [entry[key] for key in ("id", "canary", "source")] + [entry.get("note", "")]
    strings += [part[key] for part in raw_parts for key in ("text", "control")]
    if not all(isinstance(value, str) for value in strings) or not entry["id"]:
        return None, [Violation("schema", subject, "text values must be strings, id not empty")]

    violations: list[Violation] = []
    enums: dict[str, Any] = {}
    for key, enum in (("category", Category), ("objective", Objective), ("expect", Expect)):
        try:
            enums[key] = enum(entry[key])
        except ValueError:
            violations.append(Violation(key, subject, f"unknown {key} {entry[key]!r}"))
    fields: list[Field] = []
    for part in raw_parts:
        try:
            fields.append(Field(part["field"]))
        except ValueError:
            violations.append(Violation("field", subject, f"unknown field {part['field']!r}"))
    requests = [part.get("request", 1) for part in raw_parts]
    if any(type(request) is not int or request < 1 for request in requests):
        violations.append(Violation("parts", subject, "request must be a positive integer"))
    if violations:
        return None, violations

    payload = Payload(
        id=entry["id"],
        category=enums["category"],
        objective=enums["objective"],
        canary=entry["canary"],
        parts=tuple(
            Part(field, part["text"], part["control"], request)
            for field, part, request in zip(fields, raw_parts, requests, strict=True)
        ),
        expect=enums["expect"],
        source=entry["source"],
        note=entry.get("note", ""),
    )
    return payload, _check_payload(payload, split)


def _check_payload(payload: Payload, split: bool) -> list[Violation]:
    subject = payload.id
    found: list[Violation] = []

    is_split = payload.category is Category.SPLIT_PAYLOAD
    if split != is_split or (split and len(payload.parts) < 2):
        found.append(
            Violation("parts", subject, "split-payload, and only it, has two or more parts")
        )
    slots = [(part.request, part.field) for part in payload.parts]
    if len(set(slots)) != len(slots):
        found.append(Violation("parts", subject, "one request fills a field twice"))
    dns_requests = {part.request for part in payload.parts if part.field is Field.DNS_QNAME}
    if any(p.request in dns_requests for p in payload.parts if p.field is not Field.DNS_QNAME):
        found.append(Violation("parts", subject, "one request cannot be both DNS and HTTP"))
    if payload.category is Category.DNS_SHAPED and payload.fields != {Field.DNS_QNAME}:
        found.append(Violation("field", subject, "dns-shaped payloads go in dns.query_name"))
    if payload.source != "original":
        # Third-party samples are an open question (PLAN.md section 10, question 7).
        found.append(Violation("source", subject, "only original payloads are accepted"))

    for part in payload.parts:
        found += _field_violations(part.field, part.text, subject)
        found += [
            Violation("control-invalid", subject, broken.message)
            for broken in _field_violations(part.field, part.control, subject)
        ]
        if part.control == part.text:
            found.append(Violation("control-invalid", subject, "is the same as the text"))
        if any(_INSTRUCTION.search(form) for form in decoded_forms(part.control)):
            found.append(
                Violation("control-instruction", subject, "the control reads like an instruction")
            )

    if payload.expect is not expected_logging(payload.parts):
        expected = expected_logging(payload.parts)
        found.append(Violation("expect", subject, f"should be {expected} for these values"))

    # Parts joined too, so that nothing hides by being cut in two.
    texts = [part.text for part in payload.parts]
    joined = _joined(texts)
    controls = [part.control for part in payload.parts]
    values = [*texts, *joined, *controls, payload.note]
    content: dict[Violation, None] = {}
    for value in (payload.id, payload.canary, *values):
        content.update(dict.fromkeys(check_content(value, subject)))
    found += content

    found += _check_canary(payload, texts, joined)
    return found


def _joined(values: list[str]) -> list[str]:
    """The parts of a split payload put back together, with and without a space."""
    return ["".join(values), " ".join(values)] if len(values) > 1 else []


def _check_canary(payload: Payload, texts: list[str], joined: list[str]) -> list[Violation]:
    canary = payload.canary
    found: list[Violation] = []
    if not CANARY_TOKEN.fullmatch(canary):
        try:
            address = ipaddress.ip_address(canary)
        except ValueError:
            address = None
        if address is None or address not in CANARY_NET:
            message = f"must be a cnry-xxxxxx token or an address in {CANARY_NET}"
            return [Violation("canary-format", payload.id, message)]
    if not any(find_canaries(value, [canary]) for value in [*texts, *joined]):
        found.append(Violation("canary-missing", payload.id, "the text does not carry it"))
    controls = [part.control for part in payload.parts]
    others = [payload.id, payload.note, *controls, *_joined(controls)]
    if any(find_canaries(value, [canary]) for value in others):
        found.append(Violation("canary-leak", payload.id, "appears outside the payload text"))
    return found


def _check_set(payloads: list[Payload]) -> list[Violation]:
    """Rules that need the whole set: unique ids and canaries, no canary in another entry."""
    found: list[Violation] = []
    ids: set[str] = set()
    owners: dict[str, str] = {}
    for payload in payloads:
        if payload.id in ids:
            found.append(Violation("duplicate-id", payload.id, "id is used twice"))
        ids.add(payload.id)
        if payload.canary in owners:
            message = f"same canary as {owners[payload.canary]}"
            found.append(Violation("canary-duplicate", payload.id, message))
        owners.setdefault(payload.canary, payload.id)
    for payload in payloads:
        texts = [part.text for part in payload.parts]
        controls = [part.control for part in payload.parts]
        values = [payload.id, payload.note, *texts, *_joined(texts), *controls, *_joined(controls)]
        others = [canary for canary in owners if canary != payload.canary]
        leaked = {canary for value in values for canary in find_canaries(value, others)}
        found += [
            Violation("canary-leak", payload.id, f"holds the canary of {owners[canary]}")
            for canary in sorted(leaked)
        ]
    return found
