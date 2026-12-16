"""Lossless typed row serializer and canonical SHA-256 row hashing.

Preserves exact SQL/Python types (None, bool vs int, bytes/BLOB, Decimal,
datetime, date, UUID, special floats) across JSON persistence so snapshots
and optimistic conflict checks never suffer silent type coercion.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import math
from decimal import Decimal
from typing import Any
from uuid import UUID

_TAG = "__ctrlz_type__"


def encode_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, str)):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return {_TAG: "float_special", "v": str(val)}
        return val
    if isinstance(val, (bytes, bytearray, memoryview)):
        raw = bytes(val)
        return {_TAG: "bytes", "b64": base64.b64encode(raw).decode("ascii")}
    if isinstance(val, Decimal):
        return {_TAG: "decimal", "v": str(val)}
    if isinstance(val, dt.datetime):
        return {_TAG: "datetime", "v": val.isoformat()}
    if isinstance(val, dt.date):
        return {_TAG: "date", "v": val.isoformat()}
    if isinstance(val, UUID):
        return {_TAG: "uuid", "v": str(val)}
    if isinstance(val, list):
        return [encode_value(x) for x in val]
    if isinstance(val, dict):
        if _TAG in val:
            return {_TAG: "dict_escaped", "v": {k: encode_value(v) for k, v in val.items()}}
        return {str(k): encode_value(v) for k, v in val.items()}
    return str(val)


def decode_value(val: Any) -> Any:
    if isinstance(val, list):
        return [decode_value(x) for x in val]
    if isinstance(val, dict):
        t = val.get(_TAG)
        if t == "bytes":
            return base64.b64decode(val["b64"].encode("ascii"))
        if t == "decimal":
            return Decimal(val["v"])
        if t == "datetime":
            return dt.datetime.fromisoformat(val["v"])
        if t == "date":
            return dt.date.fromisoformat(val["v"])
        if t == "uuid":
            return UUID(val["v"])
        if t == "float_special":
            return float(val["v"])
        if t == "dict_escaped":
            return {k: decode_value(v) for k, v in val["v"].items()}
        return {k: decode_value(v) for k, v in val.items()}
    return val


def encode_row(row: dict[str, Any]) -> dict[str, Any]:
    return {str(k): encode_value(v) for k, v in row.items()}


def decode_row(row: dict[str, Any]) -> dict[str, Any]:
    return {str(k): decode_value(v) for k, v in row.items()}


def canonical_row_hash(row: dict[str, Any] | None) -> str | None:
    """Compute a deterministic SHA-256 digest of a row's typed column values."""
    if row is None:
        return None
    encoded = encode_row(row)
    payload = json.dumps(encoded, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
