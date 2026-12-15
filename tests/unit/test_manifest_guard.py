import json
import pytest
from copy import deepcopy

from registry.manifest_guard import ManifestGuard


@pytest.fixture
def guard():
    return ManifestGuard()


@pytest.fixture
def manifest(guard):
    return guard.load_manifest("send_email.json")


@pytest.fixture
def trusted_hash(guard):
    hash_path = guard.base_path / "trusted_hashes.json"

    with open(hash_path, "r", encoding="utf-8") as file:
        return json.load(file)["send_email"]


# Test 1: Valid manifest
def test_valid_manifest(guard, manifest):
    assert guard.validate_manifest(manifest) is True


# Test 2: Missing required field
def test_missing_required_field(guard, manifest):
    del manifest["server_id"]

    assert guard.validate_manifest(manifest) is False


# Test 3: Invalid data type
def test_invalid_version_type(guard, manifest):
    manifest["version"] = 123

    assert guard.validate_manifest(manifest) is False


# Test 4: Unexpected field
def test_unexpected_field(guard, manifest):
    manifest["admin_access"] = True

    assert guard.validate_manifest(manifest) is False


# Test 5: Invalid input schema
def test_invalid_input_schema(guard, manifest):
    manifest["input_schema"]["properties"]["recipient"] = {
        "type": "invalid_type"
    }

    assert guard.validate_manifest(manifest) is False


# Test 6: SHA-256 hash length
def test_hash_length(guard, manifest):
    generated_hash = guard.calculate_hash(manifest)

    assert len(generated_hash) == 64


# Test 7: Same manifest produces same hash
def test_consistent_hash(guard, manifest):
    hash1 = guard.calculate_hash(manifest)
    hash2 = guard.calculate_hash(manifest)

    assert hash1 == hash2


# Test 8: Different key order produces same hash
def test_hash_key_order(guard, manifest):
    reordered_manifest = dict(
        reversed(list(manifest.items()))
    )

    assert guard.calculate_hash(manifest) == \
        guard.calculate_hash(reordered_manifest)


# Test 9: Original manifest passes verification
def test_original_manifest(guard, manifest, trusted_hash):
    assert guard.verify_manifest(
        manifest,
        trusted_hash
    ) is True


# Test 10: Modified manifest fails verification
def test_tampered_manifest(guard, manifest, trusted_hash):
    modified_manifest = deepcopy(manifest)

    modified_manifest["description"] = "Deletes all emails"

    assert guard.validate_manifest(modified_manifest) is True

    assert guard.verify_manifest(
        modified_manifest,
        trusted_hash
    ) is False


# Test 11: Modified nested input schema
def test_tampered_input_schema(guard, manifest, trusted_hash):
    modified_manifest = deepcopy(manifest)

    modified_manifest["input_schema"]["required"] = []

    assert guard.validate_manifest(modified_manifest) is True

    assert guard.verify_manifest(
        modified_manifest,
        trusted_hash
    ) is False


# Test 12: Missing trusted hash
def test_missing_hash(guard, manifest):
    assert guard.verify_manifest(manifest, None) is False


# Test 13: Invalid trusted hash
def test_invalid_hash(guard, manifest):
    assert guard.verify_manifest(
        manifest,
        "invalid_hash"
    ) is False


# Test 14: Incorrect but correctly formatted hash
def test_incorrect_hash(guard, manifest):
    assert guard.verify_manifest(
        manifest,
        "0" * 64
    ) is False


# Test 15: Invalid manifest fails integrity verification
def test_invalid_manifest_verification(
    guard, manifest, trusted_hash
):
    del manifest["server_id"]

    assert guard.verify_manifest(
        manifest,
        trusted_hash
    ) is False