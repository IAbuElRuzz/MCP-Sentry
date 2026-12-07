"""Reproducible, deliberately small synthetic detector evaluation; no payload output."""

import json
from mcpsentry.dlp import OutboundInspector

# Expected sensitivity is the ground truth, including documented detector misses.
CASES = [
    ("api-key", True, {"text": "SENTRY_FAKE_SECRET_EVALUATION_123456"}),
    ("nested-password", True, {"db": {"password": "synthetic-only"}}),
    (
        "private-key",
        True,
        {"text": "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----"},
    ),
    ("email", True, {"text": "person@example.test"}),
    ("phone", True, {"text": "+39 333 123 4567"}),
    ("dni", True, {"text": "12345678Z"}),
    ("webhook", True, {"text": "whsec_" + "SYNTHETIC1234567890"}),
    ("environment-value", True, {"OPENAI_API_KEY": "synthetic-key-value"}),
    ("unlabeled-person", True, {"text": "Avery Example lives beside the blue house"}),
    (
        "unknown-business-secret",
        True,
        {"text": "Project Maple will launch next Tuesday"},
    ),
    ("plain-text", False, {"text": "The build completed successfully."}),
    ("configuration", False, {"LOG_LEVEL": "info"}),
    ("number", False, {"count": 42}),
    ("public-email", False, {"text": "public-support@example.test"}),
    ("documentation", False, {"text": "Use a password manager."}),
    ("empty", False, {}),
]


def evaluate():
    inspector = OutboundInspector({"detectors": {"international": ["es_dni"]}})
    counts = dict(true_positive=0, false_positive=0, true_negative=0, false_negative=0)
    disagreements = []
    for name, sensitive, payload in CASES:
        result = inspector.inspect("fixture__read", payload)
        detected = bool(
            result.categories or result.limit_exceeded or result.semantic_error
        )
        counts[
            ("true_" if detected == sensitive else "false_")
            + ("positive" if detected else "negative")
        ] += 1
        if sensitive != detected:
            disagreements.append(name)
    return {
        "dataset": "synthetic-v1",
        "cases": len(CASES),
        **counts,
        "false_positive_rate": counts["false_positive"] / sum(not c[1] for c in CASES),
        "false_negative_rate": counts["false_negative"] / sum(c[1] for c in CASES),
        "disagreements": disagreements,
        "scope": "Small curated detector fixture, not a population accuracy estimate or gateway bypass test",
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
