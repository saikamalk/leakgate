"""Compatibility shim: this module moved to leakgate.system.components; import from there in new code."""

from .system.components import (
    CacheEntry,
    ConversationMemory,
    PermissionStore,
    SemanticCache,
)

__all__ = ["CacheEntry", "ConversationMemory", "PermissionStore", "SemanticCache"]
