"""L1 Harness adapters, capability negotiation, and C2 OpenAI-compatible proxy."""

from ams.adapters.base import (
    CapabilityMatrix,
    CapabilityRequirements,
    HarnessAdapter,
    HarnessTurnRequest,
    HarnessTurnResponse,
    NativeStubAdapter,
    NegotiationResult,
)
from ams.adapters.openai_proxy import OpenAICompatProxyAdapter, create_proxy_app

__all__ = [
    "CapabilityMatrix",
    "CapabilityRequirements",
    "HarnessAdapter",
    "HarnessTurnRequest",
    "HarnessTurnResponse",
    "NativeStubAdapter",
    "NegotiationResult",
    "OpenAICompatProxyAdapter",
    "create_proxy_app",
]
