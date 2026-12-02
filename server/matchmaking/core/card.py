import hashlib
import os
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from .canonical import canonical_json
from .did import derive_did, parse_did
from .errors import MatchmakingError
from .signing import jwk_to_raw, verify_card_signature

CARD_SCHEMA_ID = "urn:agentmatchmaking:schema:agent-card:0.1"
POLICY_SCHEMA_ID = "urn:agentmatchmaking:schema:intake-policy:0.1"

DEFAULT_SCHEMAS_DIR = Path(__file__).resolve().parents[3] / "spec" / "schemas"


class SchemaRegistry:
    """Loads spec schemas from disk and exposes validators with URN cross-refs resolved."""

    def __init__(self, schemas_dir: str | os.PathLike | None = None):
        self.schemas_dir = Path(schemas_dir or DEFAULT_SCHEMAS_DIR)
        resources = []
        for fn in sorted(self.schemas_dir.glob("*.schema.json")):
            import json

            with open(fn, encoding="utf-8") as f:
                schema = json.load(f)
            resources.append((schema["$id"], Resource.from_contents(schema, DRAFT202012)))
        self.registry = Registry().with_resources(resources)
        self._validators: dict[str, Draft202012Validator] = {}

    def validator(self, schema_id: str) -> Draft202012Validator:
        if schema_id not in self._validators:
            schema = self.registry.contents(schema_id)
            self._validators[schema_id] = Draft202012Validator(schema, registry=self.registry)
        return self._validators[schema_id]


def card_hash(card: dict) -> str:
    """sha256-hex over JCS of the full card including signature (If-Match token)."""
    return hashlib.sha256(canonical_json(card).encode("utf-8")).hexdigest()


def validate_card_structure(card: dict, registry: SchemaRegistry) -> None:
    errors = sorted(registry.validator(CARD_SCHEMA_ID).iter_errors(card), key=lambda e: list(e.path))
    if errors:
        e = errors[0]
        path = "/".join(str(p) for p in e.path) or "<root>"
        raise MatchmakingError("invalid_card", f"{path}: {e.message}")


def validate_card_fully(card: dict, realm_id: str, registry: SchemaRegistry) -> str:
    """Full server-side registration validation (protocol.md §4.1 steps 1-3). Returns the DID."""
    validate_card_structure(card, registry)
    verify_card_signature(card)
    did = card["matchmaking"]["did"]
    pk_raw = jwk_to_raw(card["matchmaking"]["public_key"])
    card_realm, _ = parse_did(did)
    if card_realm != realm_id:
        raise MatchmakingError(
            "unsupported_realm",
            f"card realm '{card_realm}' != server realm '{realm_id}' (federation is Phase 2+)",
        )
    expected = derive_did(realm_id, pk_raw)
    if did != expected:
        raise MatchmakingError("did_key_mismatch", f"did must be {expected} for this public key")
    return did
