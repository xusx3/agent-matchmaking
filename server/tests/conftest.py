import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONF_DIR = REPO_ROOT / "spec" / "conformance"


@pytest.fixture(scope="session")
def signing_vector():
    with open(CONF_DIR / "signing" / "ed25519-vector-1.json", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="session")
def jcs_vectors():
    with open(CONF_DIR / "signing" / "jcs-vectors.json", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture(scope="session")
def policy_cases():
    with open(CONF_DIR / "policy" / "decision-cases.json", encoding="utf-8") as f:
        return json.load(f)
