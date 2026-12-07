"""Local detector extension contract. Findings contain no matched values.

Python extensions are trusted application code, not config-loaded plugins.
Matchers must be bounded and pure; untrusted classifiers belong in isolated workers.
"""

from dataclasses import dataclass, field
import math
import re
from typing import Callable, Protocol


@dataclass(frozen=True)
class Signal:
    detector_id: str
    category: str
    confidence: float
    severity: str = "high"
    action: str = "block"


@dataclass(frozen=True)
class Finding:
    detection_type: str
    detector_id: str
    confidence: float
    severity: str
    recommended_action: str
    # Paths may contain sensitive keys: memory-only, excluded from repr/audit.
    location: str = field(repr=False)
    policy_ids: tuple[str, ...] = ()


class Detector(Protocol):
    def detect(self, text: str) -> tuple[Signal, ...]: ...


@dataclass(frozen=True)
class SignatureDetector:
    signal: Signal
    pattern: re.Pattern = field(repr=False)
    validator: Callable[[str], bool] | None = field(default=None, repr=False)

    def detect(self, text):
        if any(
            self.validator is None or self.validator(m.group())
            for m in self.pattern.finditer(text)
        ):
            return (self.signal,)
        return ()


def dni(value):
    return "TRWAGMYFPDXBNJZSQVHLCKE"[int(value[:8]) % 23] == value[-1].upper()


def fiscal_code(value):
    value = value.upper()
    odd_digits = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21]
    odd_letters = [
        1,
        0,
        5,
        7,
        9,
        13,
        15,
        17,
        19,
        21,
        2,
        4,
        18,
        20,
        11,
        3,
        6,
        8,
        12,
        14,
        16,
        10,
        22,
        25,
        24,
        23,
    ]
    total = 0
    for i, char in enumerate(value[:15]):
        n = ord(char) - (48 if char.isdigit() else 65)
        total += (odd_digits if char.isdigit() else odd_letters)[n] if i % 2 == 0 else n
    return chr(65 + total % 26) == value[-1]


SIGNATURES = (
    SignatureDetector(
        Signal("azure-storage-key", "credentials", 0.95),
        re.compile(r"\bAccountKey=[A-Za-z0-9+/=]{32,128}", re.I),
    ),
    SignatureDetector(
        Signal("azure-sas-signature", "credentials", 0.9),
        re.compile(r"[?&]sig=[A-Za-z0-9%+/=_-]{16,256}", re.I),
    ),
    SignatureDetector(
        Signal("webhook-secret", "credentials", 0.95),
        re.compile(r"\bwhsec_[A-Za-z0-9]{16,128}\b"),
    ),
    SignatureDetector(
        Signal("google-oauth-token", "credentials", 0.9),
        re.compile(r"\bya29\.[A-Za-z0-9_-]{20,256}"),
    ),
)
INTERNATIONAL = {
    "es_dni": SignatureDetector(
        Signal("es-dni-checksum", "national_id", 0.9),
        re.compile(r"\b[0-9]{8}[A-Z]\b", re.I),
        dni,
    ),
    "it_codice_fiscale": SignatureDetector(
        Signal("it-fiscal-checksum", "national_id", 0.85),
        re.compile(
            r"\b[A-Z]{6}[0-9]{2}[ABCDEHLMPRST][0-9]{2}[A-Z][0-9]{3}[A-Z]\b", re.I
        ),
        fiscal_code,
    ),
}
TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,128}(?![A-Za-z0-9+/=_-])")


def validate(config):
    if not isinstance(config, dict) or set(config) - {
        "international",
        "entropy",
        "min_confidence",
    }:
        raise ValueError("Invalid detectors configuration")
    values = config.get("international", [])
    if (
        not isinstance(values, list)
        or len(values) > len(INTERNATIONAL)
        or any(v not in INTERNATIONAL for v in values)
    ):
        raise ValueError("Unsupported international detector")
    threshold = config.get("min_confidence", 0.0)
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("Detector confidence must be between zero and one")
    entropy = config.get("entropy", {})
    if (
        not isinstance(entropy, dict)
        or set(entropy) - {"enabled", "threshold"}
        or type(entropy.get("enabled", False)) is not bool
    ):
        raise ValueError("Invalid entropy configuration")
    if (
        type(entropy.get("threshold", 4.5)) not in (int, float)
        or not 3 <= entropy.get("threshold", 4.5) <= 6
    ):
        raise ValueError("Entropy threshold must be between three and six")


def detect(text, config, extensions=()):
    signals = []
    for detector in (
        *SIGNATURES,
        *(INTERNATIONAL[n] for n in config.get("international", [])),
        *extensions,
    ):
        for index, signal in enumerate(detector.detect(text)):
            if index >= 128:
                raise ValueError("Detector result limit")
            if (
                not isinstance(signal, Signal)
                or signal.category
                not in {
                    "credentials",
                    "national_id",
                    "custom",
                    "confidential_text",
                    "personal_information",
                }
                or signal.severity not in {"low", "medium", "high", "critical"}
                or signal.action != "block"
                or type(signal.confidence) not in (int, float)
                or not 0 <= signal.confidence <= 1
                or not re.fullmatch(r"[a-z0-9-]{1,64}", signal.detector_id)
            ):
                raise ValueError("Invalid local detector result")
            if signal.confidence >= config.get("min_confidence", 0.0):
                signals.append(signal)
            if len(signals) > 128:
                raise ValueError("Detector result limit")
    if config.get("entropy", {}).get("enabled", False):
        for match in TOKEN.finditer(text):
            token = match.group()
            entropy = -sum(
                (token.count(c) / len(token)) * math.log2(token.count(c) / len(token))
                for c in set(token)
            )
            if entropy >= config["entropy"].get("threshold", 4.5) and 0.6 >= config.get(
                "min_confidence", 0.0
            ):
                signals.append(Signal("entropy-token", "credentials", 0.6, "medium"))
                break
    return tuple(signals)
