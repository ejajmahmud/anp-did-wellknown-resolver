"""Core ANP DID parser, well-known agent description catalog, capability matcher, and auth verifier."""
import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote


_DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class DidResolutionError(ValueError):
    """Raised when a did:wba / did:web identifier or document is invalid."""


class ChallengeVerificationError(ValueError):
    """Raised when an ANP DID challenge proof is expired, replayed, or invalid."""


@dataclass(frozen=True)
class ParsedDid:
    did: str
    method: str
    host: str
    port: Optional[int]
    path_segments: Tuple[str, ...]
    document_url: str
    well_known_url: str


@dataclass(frozen=True)
class DidDocument:
    did: str
    verification_methods: Tuple[Dict[str, Any], ...]
    service_endpoints: Tuple[Dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AgentInterface:
    protocol: str
    url: str


@dataclass(frozen=True)
class AgentDescription:
    did: str
    name: str
    protocol_version: str
    skills: Tuple[str, ...]
    interfaces: Tuple[AgentInterface, ...]
    trust_score: float = 0.8


@dataclass(frozen=True)
class AgentMatch:
    agent: AgentDescription
    score: float
    matched_skills: Tuple[str, ...]


@dataclass(frozen=True)
class AuthChallenge:
    challenge_id: str
    did: str
    audience: str
    nonce: str
    issued_at: float
    expires_at: float


def _validate_host(raw_host: str, allow_ip: bool = False) -> Tuple[str, Optional[int]]:
    decoded = unquote(raw_host)
    port: Optional[int] = None
    host = decoded
    if ":" in decoded:
        host, port_str = decoded.rsplit(":", 1)
        if not port_str.isdigit():
            raise DidResolutionError(f"Invalid port in DID host '{decoded}'")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise DidResolutionError(f"Out-of-range port {port} in DID")
    if not host:
        raise DidResolutionError("DID host cannot be empty")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        if not allow_ip:
            raise DidResolutionError("IP literals are disallowed in DID host")
        return host, port
    labels = host.split(".")
    if len(labels) < 2 and host != "localhost":
        raise DidResolutionError(f"DID domain '{host}' must be a valid FQDN")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise DidResolutionError(f"Invalid DNS label '{label}' in DID host '{host}'")
    return host.lower(), port


def parse_did(did: str, allow_ip: bool = False) -> ParsedDid:
    if not isinstance(did, str) or not did.startswith("did:"):
        raise DidResolutionError("Identifier must start with 'did:'")
    parts = did.split(":")
    if len(parts) < 3:
        raise DidResolutionError(f"Malformed DID '{did}'")
    method = parts[1]
    if method not in ("wba", "web"):
        raise DidResolutionError(f"Unsupported DID method '{method}'; expected 'wba' or 'web'")

    host, port = _validate_host(parts[2], allow_ip=allow_ip)
    segments: List[str] = []
    for seg in parts[3:]:
        if not seg or seg in (".", "..") or "/" in seg or "\\" in seg or not _SEGMENT_RE.match(seg):
            raise DidResolutionError(f"Unsafe DID path segment '{seg}'")
        segments.append(seg)

    authority = f"{host}:{port}" if port is not None else host
    if segments:
        doc_url = f"https://{authority}/{'/'.join(segments)}/did.json"
    else:
        doc_url = f"https://{authority}/.well-known/did.json"
    well_known_url = f"https://{authority}/.well-known/agent-descriptions"
    return ParsedDid(
        did=did,
        method=method,
        host=host,
        port=port,
        path_segments=tuple(segments),
        document_url=doc_url,
        well_known_url=well_known_url,
    )


def did_to_url(did: str) -> str:
    return parse_did(did).document_url


class AnpResolver:
    """Resolves did:wba/did:web documents, agent descriptions, capabilities, and challenge proofs."""

    def __init__(self, clock: Optional[Any] = None) -> None:
        self._clock = clock or time.monotonic
        self._docs: Dict[str, DidDocument] = {}
        self._agents: Dict[str, AgentDescription] = {}
        self._active_challenges: Dict[str, AuthChallenge] = {}
        self._used_nonces: Set[str] = set()

    def _now(self) -> float:
        return float(self._clock())

    def register_did_document(self, raw_doc: Dict[str, Any]) -> DidDocument:
        if not isinstance(raw_doc, dict) or "id" not in raw_doc:
            raise DidResolutionError("DID document must be an object with 'id'")
        parsed = parse_did(str(raw_doc["id"]))
        vms = raw_doc.get("verificationMethod", [])
        if not isinstance(vms, list) or not vms:
            raise DidResolutionError("DID document must include non-empty verificationMethod list")
        services = raw_doc.get("service", [])
        if not isinstance(services, list):
            raise DidResolutionError("DID document 'service' must be a list")
        doc = DidDocument(
            did=parsed.did,
            verification_methods=tuple(vms),
            service_endpoints=tuple(services),
        )
        self._docs[parsed.did] = doc
        return doc

    def resolve_did(self, did: str) -> Tuple[ParsedDid, DidDocument]:
        parsed = parse_did(did)
        if did not in self._docs:
            raise DidResolutionError(f"DID document not found in resolver cache for '{did}'")
        return parsed, self._docs[did]

    def register_agent_description(self, raw_desc: Dict[str, Any]) -> AgentDescription:
        if not isinstance(raw_desc, dict):
            raise DidResolutionError("Agent description must be an object")
        did = str(raw_desc.get("id", ""))
        parse_did(did)
        name = str(raw_desc.get("name", "")).strip()
        if not name:
            raise DidResolutionError("Agent description missing 'name'")
        version = str(raw_desc.get("protocolVersion", "1.0"))
        skills_raw = raw_desc.get("skills", [])
        if not isinstance(skills_raw, list) or not skills_raw:
            raise DidResolutionError("Agent description requires non-empty 'skills'")
        skills = tuple(sorted({str(s).strip() for s in skills_raw if str(s).strip()}))

        ifaces_raw = raw_desc.get("interfaces", [])
        if not isinstance(ifaces_raw, list) or not ifaces_raw:
            raise DidResolutionError("Agent description requires non-empty 'interfaces'")
        interfaces: List[AgentInterface] = []
        for item in ifaces_raw:
            if not isinstance(item, dict) or not item.get("protocol") or not item.get("url"):
                raise DidResolutionError("Each interface requires 'protocol' and 'url'")
            url = str(item["url"])
            if not url.startswith(("https://", "wss://")):
                raise DidResolutionError(f"Insecure interface URL '{url}'; https:// or wss:// required")
            interfaces.append(AgentInterface(protocol=str(item["protocol"]).lower(), url=url))

        trust = float(raw_desc.get("trustScore", 0.8))
        if not 0.0 <= trust <= 1.0:
            raise DidResolutionError("trustScore must be within [0.0, 1.0]")

        desc = AgentDescription(
            did=did,
            name=name,
            protocol_version=version,
            skills=skills,
            interfaces=tuple(interfaces),
            trust_score=trust,
        )
        self._agents[did] = desc
        return desc

    def match_capabilities(
        self,
        required_skills: Sequence[str],
        protocol: Optional[str] = None,
        min_trust: float = 0.0,
    ) -> Tuple[AgentMatch, ...]:
        req = {s.strip() for s in required_skills if s.strip()}
        if not req:
            raise ValueError("required_skills cannot be empty")
        proto_filter = protocol.lower() if protocol else None

        matches: List[AgentMatch] = []
        for agent in self._agents.values():
            if agent.trust_score < min_trust:
                continue
            if proto_filter and not any(i.protocol == proto_filter for i in agent.interfaces):
                continue
            overlap = sorted(req & set(agent.skills))
            if not overlap:
                continue
            coverage = len(overlap) / len(req)
            score = round(coverage * 0.75 + agent.trust_score * 0.25, 4)
            matches.append(AgentMatch(agent=agent, score=score, matched_skills=tuple(overlap)))

        matches.sort(key=lambda m: (-m.score, -len(m.matched_skills), m.agent.did))
        return tuple(matches)

    def issue_challenge(self, did: str, audience: str, ttl_seconds: float = 60.0) -> AuthChallenge:
        self.resolve_did(did)
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = self._now()
        cid = f"chal_{secrets.token_hex(8)}"
        nonce = secrets.token_hex(16)
        chal = AuthChallenge(
            challenge_id=cid,
            did=did,
            audience=audience,
            nonce=nonce,
            issued_at=now,
            expires_at=now + ttl_seconds,
        )
        self._active_challenges[cid] = chal
        return chal

    @staticmethod
    def sign_challenge(challenge: AuthChallenge, shared_secret: str) -> str:
        msg = f"{challenge.did}|{challenge.audience}|{challenge.nonce}".encode("utf-8")
        return hmac.new(shared_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def verify_challenge_response(self, challenge_id: str, signature_hex: str, shared_secret: str) -> bool:
        chal = self._active_challenges.get(challenge_id)
        if chal is None:
            raise ChallengeVerificationError(f"Unknown or consumed challenge '{challenge_id}'")
        if chal.nonce in self._used_nonces:
            raise ChallengeVerificationError("Challenge nonce replay detected")
        if self._now() > chal.expires_at:
            self._active_challenges.pop(challenge_id, None)
            raise ChallengeVerificationError("Challenge has expired")

        expected = self.sign_challenge(chal, shared_secret)
        if not hmac.compare_digest(expected, signature_hex):
            raise ChallengeVerificationError("Invalid challenge signature")

        self._used_nonces.add(chal.nonce)
        self._active_challenges.pop(challenge_id, None)
        return True
