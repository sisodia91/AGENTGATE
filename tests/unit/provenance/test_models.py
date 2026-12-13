
import pytest
from datetime import datetime, timezone
from uuid import UUID

from pydantic import ValidationError

from provenance.models import (
    LabelCategory,
    CreateProvenanceLabel,
    ProvenanceLabel,
)


def test_supported_label_categories():
    expected_categories = {
        "prompt_injection",
        "untrusted_user_input",
        "untrusted_tool_output",
        "external_content",
        "unknown",
    }

    actual_categories = {
        category.value for category in LabelCategory
    }

    assert actual_categories == expected_categories


def test_create_provenance_label_with_valid_data():
    label = CreateProvenanceLabel(
        category=LabelCategory.UNTRUSTED_USER_INPUT,
        source="user_message",
        description="Untrusted instructions received from a user.",
    )

    assert label.category == LabelCategory.UNTRUSTED_USER_INPUT
    assert label.source == "user_message"
    assert label.description == (
        "Untrusted instructions received from a user."
    )


def test_create_label_rejects_empty_source():
    with pytest.raises(ValidationError):
        CreateProvenanceLabel(
            category=LabelCategory.UNTRUSTED_USER_INPUT,
            source="",
            description="Test description",
        )


def test_create_label_rejects_empty_description():
    with pytest.raises(ValidationError):
        CreateProvenanceLabel(
            category=LabelCategory.UNTRUSTED_USER_INPUT,
            source="user_message",
            description="",
        )


def test_create_label_rejects_invalid_sha256():
    with pytest.raises(ValidationError):
        CreateProvenanceLabel(
            category=LabelCategory.UNTRUSTED_USER_INPUT,
            source="user_message",
            description="Test description",
            content_sha256="invalid_hash",
        )


def test_create_label_rejects_unexpected_fields():
    with pytest.raises(ValidationError):
        CreateProvenanceLabel(
            category=LabelCategory.UNTRUSTED_USER_INPUT,
            source="user_message",
            description="Test description",
            unexpected_field="not_allowed",
        )


def test_provenance_label_generates_default_metadata():
    label = ProvenanceLabel(
        category=LabelCategory.UNTRUSTED_USER_INPUT,
        source="user_message",
        description="Test provenance record",
        session_id="session_001",
    )

    assert isinstance(label.label_id, UUID)
    assert label.session_id == "session_001"
    assert isinstance(label.created_at, datetime)
    assert label.created_at.tzinfo is not None
    assert label.created_at.utcoffset() == timezone.utc.utcoffset(
        label.created_at
    )
