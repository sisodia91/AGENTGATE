import json
from pathlib import Path
import hashlib
import hmac
import re

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError, SchemaError


class ManifestGuard:

    def __init__(self):
        self.base_path = Path(__file__).parent

        schema_path = self.base_path / "manifest_schema.json"

        with open(schema_path, "r", encoding="utf-8") as file:
            self.schema = json.load(file)

        Draft202012Validator.check_schema(self.schema)

        self.validator = Draft202012Validator(self.schema)

    def load_manifest(self, file_name: str):
        manifest_path = self.base_path / "manifests" / file_name

        with open(manifest_path, "r", encoding="utf-8") as file:
            return json.load(file)

    def validate_manifest(self, manifest: dict):
        try:
            self.validator.validate(manifest)

            Draft202012Validator.check_schema(
                manifest["input_schema"]
            )

            return True

        except (ValidationError, SchemaError) as error:
            print("Validation error:", error.message)
            return False

    def calculate_hash(self, manifest: dict) -> str:

        manifest_string = json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        )

        manifest_bytes = manifest_string.encode("utf-8")

        return hashlib.sha256(manifest_bytes).hexdigest()

    def verify_manifest(
        self,
        manifest: dict,
        expected_hash: str
    ) -> bool:

        if not self.validate_manifest(manifest):
            return False

        if not isinstance(expected_hash, str):
            return False

        if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
            return False

        try:
            current_hash = self.calculate_hash(manifest)
        except (TypeError, ValueError):
            return False

        return hmac.compare_digest(
            current_hash,
            expected_hash
        )