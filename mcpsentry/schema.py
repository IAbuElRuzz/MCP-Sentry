"""Bounded JSON Schema subset. Unsupported constraints fail closed.

No network, regex, coercion, defaults, payload caches or reflected diagnostics.
This is deliberately not a full JSON Schema implementation.
"""

import math

TYPES = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})
ANNOTATIONS = frozenset(
    {
        "title",
        "description",
        "$comment",
        "default",
        "examples",
        "deprecated",
        "readOnly",
        "writeOnly",
        "format",
    }
)
KEYWORDS = ANNOTATIONS | {
    "$schema",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "minProperties",
    "maxProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "enum",
    "const",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
}
DIALECTS = frozenset(
    {
        "https://json-schema.org/draft/2020-12/schema",
        "https://json-schema.org/draft/2020-12/schema#",
        "http://json-schema.org/draft-07/schema#",
        "https://json-schema.org/draft-07/schema#",
    }
)


class Rejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Budget:
    def __init__(self):
        self.steps = 0
        self.characters = 0

    def tick(self, depth=0, characters=0):
        self.steps += 1
        self.characters += characters
        if self.steps > 50_000 or depth > 32 or self.characters > 1_048_576:
            raise Rejected("schema_inspection_limit")


def number(value):
    return type(value) is int or type(value) is float and math.isfinite(value)


def json_value(value, budget, depth=0):
    budget.tick(depth)
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise Rejected("schema_invalid")
            budget.tick(depth, len(key))
            json_value(child, budget, depth + 1)
    elif isinstance(value, list):
        for child in value:
            json_value(child, budget, depth + 1)
    elif isinstance(value, str):
        budget.tick(depth, len(value))
    elif value is not None and type(value) is not bool and not number(value):
        raise Rejected("schema_invalid")


def equal(a, b, budget, depth=0):
    """JSON equality: booleans differ from numbers, 1 equals 1.0."""
    budget.tick(depth)
    if number(a) and number(b):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(
            equal(a[k], b[k], budget, depth + 1) for k in a
        )
    if isinstance(a, list):
        return len(a) == len(b) and all(
            equal(x, y, budget, depth + 1) for x, y in zip(a, b, strict=True)
        )
    if isinstance(a, str):
        budget.tick(depth, len(a) + len(b))
    return a == b


def check(schema, budget, depth=0):
    budget.tick(depth)
    if type(schema) is bool:
        return
    if not isinstance(schema, dict):
        raise Rejected("schema_invalid")
    if set(schema) - KEYWORDS:
        raise Rejected("schema_unsupported")
    if "$schema" in schema and schema["$schema"] not in DIALECTS:
        raise Rejected("schema_unsupported")
    if "type" in schema:
        values = (
            schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        )
        if (
            not values
            or any(not isinstance(v, str) or v not in TYPES for v in values)
            or len(set(values)) != len(values)
        ):
            raise Rejected("schema_invalid")
    for key in ("title", "description", "$comment", "format"):
        if key in schema and not isinstance(schema[key], str):
            raise Rejected("schema_invalid")
    for key in ("deprecated", "readOnly", "writeOnly", "uniqueItems"):
        if key in schema and type(schema[key]) is not bool:
            raise Rejected("schema_invalid")
    if "examples" in schema and not isinstance(schema["examples"], list):
        raise Rejected("schema_invalid")
    for key in (
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ):
        if key in schema and (type(schema[key]) is not int or schema[key] < 0):
            raise Rejected("schema_invalid")
    for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if key in schema and not number(schema[key]):
            raise Rejected("schema_invalid")
    if "required" in schema:
        values = schema["required"]
        if (
            not isinstance(values, list)
            or any(not isinstance(v, str) for v in values)
            or len(set(values)) != len(values)
        ):
            raise Rejected("schema_invalid")
    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list) or not values:
            raise Rejected("schema_invalid")
        for i, value in enumerate(values):
            if any(equal(value, prior, budget) for prior in values[:i]):
                raise Rejected("schema_invalid")
    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            raise Rejected("schema_invalid")
        for value in schema["properties"].values():
            check(value, budget, depth + 1)
    for key in ("items", "additionalProperties", "not", "if", "then", "else"):
        if key in schema:
            check(schema[key], budget, depth + 1)
    for key in ("allOf", "anyOf", "oneOf"):
        if key in schema:
            values = schema[key]
            if not isinstance(values, list) or not values:
                raise Rejected("schema_invalid")
            for value in values:
                check(value, budget, depth + 1)


def is_type(value, kind):
    return {
        "null": value is None,
        "boolean": type(value) is bool,
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "number": number(value),
        "integer": type(value) is int
        or type(value) is float
        and math.isfinite(value)
        and value.is_integer(),
    }[kind]


def accepts(schema, value, budget, depth=0):
    budget.tick(depth)
    if type(schema) is bool:
        return schema
    kinds = schema.get("type", [])
    kinds = [kinds] if isinstance(kinds, str) else kinds
    if kinds and not any(is_type(value, kind) for kind in kinds):
        return False
    if "const" in schema and not equal(value, schema["const"], budget):
        return False
    if "enum" in schema and not any(
        equal(value, item, budget) for item in schema["enum"]
    ):
        return False
    if isinstance(value, dict):
        if (
            not schema.get("minProperties", 0)
            <= len(value)
            <= schema.get("maxProperties", math.inf)
        ):
            return False
        if any(key not in value for key in schema.get("required", [])):
            return False
        properties = schema.get("properties", {})
        for key, item in value.items():
            if not accepts(
                properties.get(key, schema.get("additionalProperties", True)),
                item,
                budget,
                depth + 1,
            ):
                return False
    elif isinstance(value, list):
        if (
            not schema.get("minItems", 0)
            <= len(value)
            <= schema.get("maxItems", math.inf)
        ):
            return False
        if schema.get("uniqueItems", False):
            for i, item in enumerate(value):
                if any(equal(item, prior, budget) for prior in value[:i]):
                    return False
        if "items" in schema and not all(
            accepts(schema["items"], item, budget, depth + 1) for item in value
        ):
            return False
    elif isinstance(value, str):
        if (
            not schema.get("minLength", 0)
            <= len(value)
            <= schema.get("maxLength", math.inf)
        ):
            return False
    elif number(value):
        for key, passed in (
            ("minimum", value >= schema.get("minimum", -math.inf)),
            ("maximum", value <= schema.get("maximum", math.inf)),
            ("exclusiveMinimum", value > schema.get("exclusiveMinimum", -math.inf)),
            ("exclusiveMaximum", value < schema.get("exclusiveMaximum", math.inf)),
        ):
            if key in schema and not passed:
                return False
    if "allOf" in schema and not all(
        accepts(s, value, budget, depth + 1) for s in schema["allOf"]
    ):
        return False
    if "anyOf" in schema and not any(
        accepts(s, value, budget, depth + 1) for s in schema["anyOf"]
    ):
        return False
    if (
        "oneOf" in schema
        and sum(accepts(s, value, budget, depth + 1) for s in schema["oneOf"]) != 1
    ):
        return False
    if "not" in schema and accepts(schema["not"], value, budget, depth + 1):
        return False
    if "if" in schema:
        branch = "then" if accepts(schema["if"], value, budget, depth + 1) else "else"
        if branch in schema and not accepts(schema[branch], value, budget, depth + 1):
            return False
    return True


def validate(schema, arguments=None, *, definition_only=False):
    """Return a fixed rejection code or None; never return instance/schema values."""
    try:
        budget = Budget()
        json_value(schema, budget)
        if not isinstance(schema, dict):
            raise Rejected("schema_invalid")
        check(schema, budget)
        if definition_only:
            return None
        json_value(arguments, budget)
        if not accepts(schema, arguments, budget):
            return "arguments_schema_invalid"
        return None
    except Rejected as exc:
        return exc.code
    except Exception:
        return "schema_inspection_failed"


OUTPUT_CODES = {
    "schema_invalid": "output_schema_invalid",
    "schema_unsupported": "output_schema_unsupported",
    "schema_inspection_limit": "output_schema_inspection_limit",
    "schema_inspection_failed": "output_schema_inspection_failed",
    "arguments_schema_invalid": "output_schema_mismatch",
}


def validate_output(tool, result=None):
    """Check a tool's output schema, and a result against it when one is given.

    Tools without an output schema are not checked. A tool error may omit
    structured content; any structured content that is present must conform.
    """
    if "outputSchema" not in tool:
        return None
    if result is not None and "structuredContent" not in result:
        if result.get("isError"):
            return None
        return "output_schema_mismatch"
    code = validate(
        tool["outputSchema"],
        None if result is None else result["structuredContent"],
        definition_only=result is None,
    )
    return OUTPUT_CODES[code] if code else None
