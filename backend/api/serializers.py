"""
serializers.py

DRF serializers for request validation. These ensure every incoming
vulnerability has valid CVSS v3.1 sub-metric values before the data
reaches the ML engine.

Valid values are derived from:
- CVSS v3.1 specification (attack_vector, attack_complexity, etc.)
- The 9 vulnerability types used in V2 training data
- The 5 input_type categories from generate_dataset_v2.py
"""

from rest_framework import serializers


# ── Valid choices (must match what the ML model was trained on) ────────────

VULN_TYPES = [
    "XSS",
    "CSRF",
    "IDOR",
    "SQLi",
    "LFI",
    "File Upload",
    "SSRF",
    "Open Redirect",
    "Weak Session Handling",
]

ATTACK_VECTOR_CHOICES = ["PHYSICAL", "LOCAL", "ADJACENT_NETWORK", "NETWORK"]
ATTACK_COMPLEXITY_CHOICES = ["LOW", "HIGH"]
PRIVILEGES_REQUIRED_CHOICES = ["NONE", "LOW", "HIGH"]
USER_INTERACTION_CHOICES = ["NONE", "REQUIRED"]
SCOPE_CHOICES = ["UNCHANGED", "CHANGED"]
CIA_CHOICES = ["NONE", "LOW", "HIGH"]
INPUT_TYPE_CHOICES = ["cookie", "parameter", "file", "header", "url"]


# ── Vulnerability serializer (11 fields per vuln) ─────────────────────────

class VulnerabilitySerializer(serializers.Serializer):
    """Validates a single vulnerability with all 11 required fields."""

    type = serializers.ChoiceField(choices=VULN_TYPES)
    attack_vector = serializers.ChoiceField(choices=ATTACK_VECTOR_CHOICES)
    attack_complexity = serializers.ChoiceField(choices=ATTACK_COMPLEXITY_CHOICES)
    privileges_required = serializers.ChoiceField(choices=PRIVILEGES_REQUIRED_CHOICES)
    user_interaction = serializers.ChoiceField(choices=USER_INTERACTION_CHOICES)
    scope = serializers.ChoiceField(choices=SCOPE_CHOICES)
    confidentiality = serializers.ChoiceField(choices=CIA_CHOICES)
    integrity = serializers.ChoiceField(choices=CIA_CHOICES)
    availability = serializers.ChoiceField(choices=CIA_CHOICES)
    exposes_session = serializers.IntegerField(min_value=0, max_value=1)
    input_type = serializers.ChoiceField(choices=INPUT_TYPE_CHOICES)


# ── Predict Pair request ──────────────────────────────────────────────────

class PredictPairSerializer(serializers.Serializer):
    """Validates the POST /api/predict-pair/ request body."""

    vuln_a = VulnerabilitySerializer()
    vuln_b = VulnerabilitySerializer()
    same_target = serializers.BooleanField()


# ── Attack Graph request ──────────────────────────────────────────────────

class GraphVulnerabilitySerializer(VulnerabilitySerializer):
    """Extends VulnerabilitySerializer with a client-generated ID."""

    id = serializers.CharField(max_length=100)


class BuildAttackGraphSerializer(serializers.Serializer):
    """Validates the POST /api/build-attack-graph/ request body."""

    vulnerabilities = GraphVulnerabilitySerializer(many=True)
    same_target = serializers.BooleanField()

    def validate_vulnerabilities(self, value):
        if len(value) < 2:
            raise serializers.ValidationError(
                "At least 2 vulnerabilities are required to build an attack graph."
            )
        if len(value) > 20:
            raise serializers.ValidationError(
                "Maximum 20 vulnerabilities allowed (permutation count grows "
                "quadratically — 20 vulns = 380 pair evaluations)."
            )

        # Check for duplicate IDs
        ids = [v["id"] for v in value]
        if len(ids) != len(set(ids)):
            raise serializers.ValidationError(
                "Vulnerability IDs must be unique."
            )

        return value
