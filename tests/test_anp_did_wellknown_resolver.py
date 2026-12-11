import contextlib
import io
import json
import os
import tempfile
import unittest
from anp_did_wellknown_resolver import (
    AnpResolver,
    ChallengeVerificationError,
    DidResolutionError,
    did_to_url,
    parse_did,
)
from anp_did_wellknown_resolver.cli import main


class _Clock:
    def __init__(self, t: float = 50.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class TestAnpDidWellknownResolver(unittest.TestCase):
    def test_parses_did_wba_and_did_web_to_https_urls(self):
        p1 = parse_did("did:wba:agents.acme.example")
        self.assertEqual(p1.document_url, "https://agents.acme.example/.well-known/did.json")
        self.assertEqual(p1.well_known_url, "https://agents.acme.example/.well-known/agent-descriptions")
        self.assertEqual(
            did_to_url("did:web:agents.acme.example:v1:planner"),
            "https://agents.acme.example/v1/planner/did.json",
        )

    def test_rejects_unsafe_dids_and_traversal(self):
        for bad in (
            "did:key:z6Mk",
            "did:wba:127.0.0.1",
            "did:wba:acme.example:..",
            "did:web:bad host",
        ):
            with self.assertRaises(DidResolutionError):
                parse_did(bad)

    def test_capability_matcher_ranks_by_coverage_and_trust(self):
        res = AnpResolver()
        res.register_agent_description({
            "id": "did:wba:a.example",
            "name": "Partial Agent",
            "skills": ["search"],
            "trustScore": 0.99,
            "interfaces": [{"protocol": "jsonrpc", "url": "https://a.example/rpc"}],
        })
        res.register_agent_description({
            "id": "did:wba:b.example",
            "name": "Full Agent",
            "skills": ["search", "book"],
            "trustScore": 0.85,
            "interfaces": [{"protocol": "jsonrpc", "url": "https://b.example/rpc"}],
        })
        matches = res.match_capabilities(["search", "book"], protocol="jsonrpc", min_trust=0.8)
        self.assertEqual(len(matches), 2)
        self.assertEqual(matches[0].agent.did, "did:wba:b.example")

    def test_challenge_verification_blocks_replay_and_expiry(self):
        clock = _Clock(100.0)
        res = AnpResolver(clock=clock)
        res.register_did_document({"id": "did:wba:peer.example", "verificationMethod": [{"id": "#k1"}]})

        chal = res.issue_challenge("did:wba:peer.example", "verifier.example", ttl_seconds=10.0)
        sig = res.sign_challenge(chal, "s3cr3t")
        self.assertTrue(res.verify_challenge_response(chal.challenge_id, sig, "s3cr3t"))

        with self.assertRaises(ChallengeVerificationError):
            res.verify_challenge_response(chal.challenge_id, sig, "s3cr3t")

        chal2 = res.issue_challenge("did:wba:peer.example", "verifier.example", ttl_seconds=5.0)
        sig2 = res.sign_challenge(chal2, "s3cr3t")
        clock.t = 106.0
        with self.assertRaises(ChallengeVerificationError):
            res.verify_challenge_response(chal2.challenge_id, sig2, "s3cr3t")

    def test_rejects_bad_hmac_and_insecure_interface(self):
        res = AnpResolver()
        with self.assertRaises(DidResolutionError):
            res.register_agent_description({
                "id": "did:wba:bad.example",
                "name": "Plain HTTP",
                "skills": ["ping"],
                "interfaces": [{"protocol": "http", "url": "http://bad.example/rpc"}],
            })
        res.register_did_document({"id": "did:wba:good.example", "verificationMethod": [{"id": "#k1"}]})
        c = res.issue_challenge("did:wba:good.example", "aud")
        with self.assertRaises(ChallengeVerificationError):
            res.verify_challenge_response(c.challenge_id, "0" * 64, "secret")

    def test_cli_demo_and_catalog_file(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["challengeVerified"])
        self.assertEqual(data["matches"][0]["name"], "Demo Concierge Agent")

        with tempfile.TemporaryDirectory() as tmp:
            cp = os.path.join(tmp, "catalog.json")
            with open(cp, "w", encoding="utf-8") as fh:
                json.dump([{
                    "id": "did:wba:shop.example:bot",
                    "name": "Shop Bot",
                    "skills": ["checkout"],
                    "interfaces": [{"protocol": "https", "url": "https://shop.example/bot"}],
                }], fh)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--did", "did:wba:shop.example:bot", "--catalog", cp, "--skill", "checkout"])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["matches"][0]["name"], "Shop Bot")
