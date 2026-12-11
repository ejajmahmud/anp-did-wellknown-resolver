"""ANP DID Well-Known Resolver: did:wba/did:web resolver, agent-descriptions catalog, and challenge auth."""
from .core import (
    AgentDescription,
    AgentInterface,
    AgentMatch,
    AnpResolver,
    AuthChallenge,
    ChallengeVerificationError,
    DidDocument,
    DidResolutionError,
    ParsedDid,
    did_to_url,
    parse_did,
)

__version__ = "0.1.0"
__all__ = [
    "AgentDescription",
    "AgentInterface",
    "AgentMatch",
    "AnpResolver",
    "AuthChallenge",
    "ChallengeVerificationError",
    "DidDocument",
    "DidResolutionError",
    "ParsedDid",
    "did_to_url",
    "parse_did",
]
