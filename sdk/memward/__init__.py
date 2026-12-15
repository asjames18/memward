"""Minimal MemWard Python SDK: HTTP client, generic adapter, and Mem0 shim."""

from .adapter import AdapterResult, Mem0Shim, MemoryStoreAdapter
from .client import (
    DECISIONS,
    FAIL_CLOSED_CATEGORY,
    SLOT_TYPES,
    SOURCE_CLASSES,
    DeleteResult,
    MemWardClient,
    Verdict,
    WriteResult,
)

__all__ = [
    "AdapterResult",
    "DECISIONS",
    "DeleteResult",
    "FAIL_CLOSED_CATEGORY",
    "Mem0Shim",
    "MemWardClient",
    "MemoryStoreAdapter",
    "SLOT_TYPES",
    "SOURCE_CLASSES",
    "Verdict",
    "WriteResult",
]
