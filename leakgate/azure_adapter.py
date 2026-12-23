"""Compatibility shim: this module moved to leakgate.targets.azure; import from there in new code."""

from .targets.azure import AzureAISearchAdapter, build_security_filter

__all__ = ["AzureAISearchAdapter", "build_security_filter"]
