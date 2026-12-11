"""CLI for ANP DID Well-Known Resolver."""
import argparse
import json
from typing import List, Optional
from .core import AnpResolver, did_to_url


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve ANP DIDs, match agent descriptions, and verify challenges")
    parser.add_argument("--did", default="did:wba:agents.demo.example:concierge", help="DID to resolve")
    parser.add_argument("--catalog", help="Path to JSON file containing agentDescriptions list")
    parser.add_argument("--skill", default="hotel_booking", help="Required capability skill to match")
    args = parser.parse_args(argv)

    resolver = AnpResolver()
    if args.catalog:
        with open(args.catalog, "r", encoding="utf-8") as fh:
            entries = json.load(fh)
        for entry in entries:
            resolver.register_did_document({
                "id": entry["id"],
                "verificationMethod": [{"id": f"{entry['id']}#k1", "type": "HmacSha256Key2026"}],
            })
            resolver.register_agent_description(entry)
    else:
        resolver.register_did_document({
            "id": args.did,
            "verificationMethod": [{"id": f"{args.did}#k1", "type": "HmacSha256Key2026"}],
        })
        resolver.register_agent_description({
            "id": args.did,
            "name": "Demo Concierge Agent",
            "protocolVersion": "1.0",
            "trustScore": 0.92,
            "skills": ["flight_search", "hotel_booking"],
            "interfaces": [{"protocol": "jsonrpc", "url": "https://agents.demo.example/rpc"}],
        })

    chal = resolver.issue_challenge(args.did, audience="gateway.local")
    sig = resolver.sign_challenge(chal, "demo-secret")
    verified = resolver.verify_challenge_response(chal.challenge_id, sig, "demo-secret")
    matches = resolver.match_capabilities([args.skill])

    print(
        json.dumps(
            {
                "did": args.did,
                "documentUrl": did_to_url(args.did),
                "challengeVerified": verified,
                "matches": [
                    {"did": m.agent.did, "name": m.agent.name, "score": m.score, "skills": list(m.matched_skills)}
                    for m in matches
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
