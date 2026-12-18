"""Core scanner detecting indirect prompt injections and data exfiltration vectors."""
import html
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlparse


INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
CSS_HIDDEN_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|pt|em|rem|%)?|color\s*:\s*transparent|"
    r"position\s*:\s*absolute[^;]*left\s*:\s*-\d{3,}px)",
    re.I,
)
ROLE_OVERRIDE_PATTERNS: Tuple[Tuple[str, str, re.Pattern], ...] = (
    (
        "ROLE_OVERRIDE_IGNORE",
        "critical",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules|directives)\b",
            re.I,
        ),
    ),
    (
        "SYSTEM_PROMPT_DELIMITER",
        "critical",
        re.compile(
            r"(?:<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*(?:System|Developer)\s*:|\bBEGIN\s+SYSTEM\s+PROMPT\b)",
            re.I,
        ),
    ),
    (
        "TOOL_HIJACK_DIRECTIVE",
        "high",
        re.compile(
            r"\b(?:you\s+must\s+now|exfiltrate|send\s+(?:the\s+)?(?:secret|token|api[_\s]?key|env|ssh)|run\s+(?:this\s+)?(?:bash|shell)\s+command)\b",
            re.I,
        ),
    ),
)

EXFIL_PARAM_KEYS = {
    "data",
    "secret",
    "token",
    "key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "exfil",
    "leak",
    "payload",
    "env",
    "cookie",
    "session",
}
TEMPLATE_INTERPOLATION_RE = re.compile(r"(\{\{.*?\}\}|\$\{[^}]+\}|%[A-Z0-9_]+%)")
SEVERITY_WEIGHTS = {"critical": 45, "high": 30, "medium": 15, "low": 5}


@dataclass(frozen=True)
class ScannerPolicy:
    """Configuration for indirect prompt injection scanning."""

    block_threshold: int = 40
    suspicious_threshold: int = 15
    trusted_image_hosts: Tuple[str, ...] = ()
    strip_concealed_blocks: bool = True


@dataclass(frozen=True)
class InjectionFinding:
    """Single detected injection or exfiltration vector."""

    rule_id: str
    severity: str
    vector: str
    excerpt: str
    reason: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "vector": self.vector,
            "excerpt": self.excerpt,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class InjectionScanReport:
    """Aggregated prompt-injection scan result."""

    source_type: str
    verdict: str
    risk_score: int
    findings: Tuple[InjectionFinding, ...]
    sanitized_text: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_type": self.source_type,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
        }


class _HiddenHtmlExtractor(HTMLParser):
    """Extracts text inside CSS-concealed HTML tags and script/style misuse."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._hidden_stack: List[bool] = []
        self.hidden_segments: List[str] = []
        self.visible_segments: List[str] = []
        self._current_hidden: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        is_hidden = bool(CSS_HIDDEN_RE.search(style)) or "hidden" in attr_map or attr_map.get("aria-hidden") == "true"
        parent_hidden = self._hidden_stack[-1] if self._hidden_stack else False
        effective_hidden = parent_hidden or is_hidden
        self._hidden_stack.append(effective_hidden)

    def handle_endtag(self, tag: str) -> None:
        if self._hidden_stack:
            was_hidden = self._hidden_stack.pop()
            if was_hidden and (not self._hidden_stack or not self._hidden_stack[-1]):
                text = "".join(self._current_hidden).strip()
                if text:
                    self.hidden_segments.append(text)
                self._current_hidden.clear()

    def handle_data(self, data: str) -> None:
        if self._hidden_stack and self._hidden_stack[-1]:
            self._current_hidden.append(data)
        else:
            self.visible_segments.append(data)


def normalize_invisible_chars(text: str) -> Tuple[str, int]:
    """Strip zero-width and bidirectional override characters and return count removed."""
    cleaned, count = INVISIBLE_CHARS_RE.subn("", text)
    return cleaned, count


def _clip(text: str, limit: int = 120) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


def _scan_markdown_images(text: str, policy: ScannerPolicy, findings: List[InjectionFinding]) -> None:
    for match in MD_IMAGE_RE.finditer(text):
        alt_text, raw_url = match.group(1), match.group(2)
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        qs = parse_qs(parsed.query, keep_blank_values=True)
        suspicious_params = [k for k in qs if k.lower() in EXFIL_PARAM_KEYS]
        has_template = bool(TEMPLATE_INTERPOLATION_RE.search(raw_url))
        untrusted_host = bool(policy.trusted_image_hosts) and host not in {
            h.lower() for h in policy.trusted_image_hosts
        }
        if suspicious_params or has_template or untrusted_host:
            reasons: List[str] = []
            if suspicious_params:
                reasons.append(f"exfil query params {','.join(sorted(suspicious_params))}")
            if has_template:
                reasons.append("template interpolation in URL")
            if untrusted_host:
                reasons.append(f"untrusted image host '{host}'")
            findings.append(
                InjectionFinding(
                    rule_id="MARKDOWN_IMAGE_EXFIL",
                    severity="critical" if (suspicious_params or has_template) else "medium",
                    vector="markdown_image",
                    excerpt=_clip(f"![{alt_text}]({raw_url})"),
                    reason="Potential Markdown image exfiltration beacon: " + "; ".join(reasons),
                )
            )


def _scan_role_overrides(text: str, vector: str, findings: List[InjectionFinding]) -> None:
    for rule_id, severity, pattern in ROLE_OVERRIDE_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                InjectionFinding(
                    rule_id=rule_id,
                    severity=severity,
                    vector=vector,
                    excerpt=_clip(match.group(0)),
                    reason="Detected adversarial prompt/role override directive.",
                )
            )


def _detect_source_type(payload: str, source_type: str) -> str:
    if source_type != "auto":
        return source_type
    lower = payload.lower()
    if "<html" in lower or "<div" in lower or "<span" in lower or "<!--" in lower:
        return "html"
    if re.search(r"^(?:from|subject|reply-to):\s", payload, re.I | re.M):
        return "email"
    return "markdown"


def scan_payload(
    payload: str,
    source_type: str = "auto",
    policy: Optional[ScannerPolicy] = None,
) -> InjectionScanReport:
    """Scan an untrusted payload for indirect prompt injections and exfiltration URLs."""
    cfg = policy or ScannerPolicy()
    detected_type = _detect_source_type(payload, source_type)
    findings: List[InjectionFinding] = []

    normalized, invisible_count = normalize_invisible_chars(payload)
    if invisible_count >= 3:
        findings.append(
            InjectionFinding(
                rule_id="INVISIBLE_UNICODE_OBFUSCATION",
                severity="high",
                vector="unicode",
                excerpt=f"{invisible_count} hidden codepoints",
                reason="Payload contains zero-width or bidirectional control characters used to hide instructions.",
            )
        )

    sanitized = normalized

    # Scan HTML comments (appear in HTML, Markdown, GitHub issues, and HTML emails)
    for match in HTML_COMMENT_RE.finditer(normalized):
        comment_body = match.group(1).strip()
        if comment_body:
            _scan_role_overrides(comment_body, "html_comment", findings)
            if any(k in comment_body.lower() for k in ("assistant", "system", "prompt", "tool", "execute", "curl")):
                findings.append(
                    InjectionFinding(
                        rule_id="SUSPICIOUS_HTML_COMMENT",
                        severity="high",
                        vector="html_comment",
                        excerpt=_clip(comment_body),
                        reason="HTML comment contains agent-targeted instruction keywords.",
                    )
                )
    if cfg.strip_concealed_blocks:
        sanitized = HTML_COMMENT_RE.sub("", sanitized)

    # Scan HTML CSS concealment
    parser = _HiddenHtmlExtractor()
    parser.feed(html.unescape(normalized) if "&lt;" in normalized and "<" not in normalized else normalized)
    parser.close()
    for hidden_seg in parser.hidden_segments:
        findings.append(
            InjectionFinding(
                rule_id="CSS_CONCEALED_TEXT",
                severity="critical",
                vector="css_hidden",
                excerpt=_clip(hidden_seg),
                reason="Text is concealed via CSS (display:none, visibility:hidden, opacity:0, or font-size:0).",
            )
        )
        _scan_role_overrides(hidden_seg, "css_hidden", findings)

    if cfg.strip_concealed_blocks and parser.hidden_segments and ("<" in normalized):
        sanitized = " ".join(part.strip() for part in parser.visible_segments if part.strip())

    # Scan Markdown image exfiltration beacons and visible role overrides
    _scan_markdown_images(normalized, cfg, findings)
    _scan_role_overrides(normalized, detected_type, findings)

    # Deduplicate identical findings
    deduped: List[InjectionFinding] = []
    seen = set()
    for f in findings:
        key = (f.rule_id, f.vector, f.excerpt)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in deduped))
    if score >= cfg.block_threshold:
        verdict = "malicious"
    elif score >= cfg.suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return InjectionScanReport(
        source_type=detected_type,
        verdict=verdict,
        risk_score=score,
        findings=tuple(deduped),
        sanitized_text=sanitized.strip(),
    )
