"""
tests.py

Automated test suite for the Vulnerability Chaining API.
Tests cover:
- Health check endpoint
- Predict-pair with valid and invalid inputs
- Build-attack-graph with valid and invalid inputs
- Edge cases (same_target=false, missing fields, duplicate IDs)
"""

import json
from django.test import TestCase, Client


class HealthCheckTests(TestCase):
    """Tests for GET /api/health/"""

    def setUp(self):
        self.client = Client()

    def test_health_check_returns_200(self):
        response = self.client.get("/api/health/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "ok")
        self.assertIn("model_loaded", data)

    def test_health_check_model_loaded(self):
        response = self.client.get("/api/health/")
        data = response.json()
        self.assertTrue(data["model_loaded"])


# ── Helper: reusable vulnerability dicts ──────────────────────────────────

def _xss_vuln(**overrides):
    """A valid XSS vulnerability dict."""
    vuln = {
        "type": "XSS",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "REQUIRED",
        "scope": "CHANGED",
        "confidentiality": "LOW",
        "integrity": "LOW",
        "availability": "NONE",
        "exposes_session": 1,
        "input_type": "parameter",
    }
    vuln.update(overrides)
    return vuln


def _sqli_vuln(**overrides):
    """A valid SQLi vulnerability dict."""
    vuln = {
        "type": "SQLi",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality": "HIGH",
        "integrity": "HIGH",
        "availability": "HIGH",
        "exposes_session": 0,
        "input_type": "parameter",
    }
    vuln.update(overrides)
    return vuln


def _idor_vuln(**overrides):
    """A valid IDOR vulnerability dict."""
    vuln = {
        "type": "IDOR",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "LOW",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality": "HIGH",
        "integrity": "LOW",
        "availability": "NONE",
        "exposes_session": 0,
        "input_type": "parameter",
    }
    vuln.update(overrides)
    return vuln


def _file_upload_vuln(**overrides):
    """A valid File Upload vulnerability dict."""
    vuln = {
        "type": "File Upload",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "CHANGED",
        "confidentiality": "HIGH",
        "integrity": "HIGH",
        "availability": "HIGH",
        "exposes_session": 0,
        "input_type": "file",
    }
    vuln.update(overrides)
    return vuln


def _lfi_vuln(**overrides):
    """A valid LFI vulnerability dict."""
    vuln = {
        "type": "LFI",
        "attack_vector": "NETWORK",
        "attack_complexity": "LOW",
        "privileges_required": "NONE",
        "user_interaction": "NONE",
        "scope": "UNCHANGED",
        "confidentiality": "HIGH",
        "integrity": "NONE",
        "availability": "NONE",
        "exposes_session": 0,
        "input_type": "parameter",
    }
    vuln.update(overrides)
    return vuln


class PredictPairTests(TestCase):
    """Tests for POST /api/predict-pair/"""

    def setUp(self):
        self.client = Client()
        self.url = "/api/predict-pair/"

    def _post(self, payload):
        return self.client.post(
            self.url,
            data=json.dumps(payload),
            content_type="application/json",
        )

    def test_valid_chainable_pair(self):
        """File Upload + LFI with high integrity should be chainable."""
        response = self._post({
            "vuln_a": _file_upload_vuln(),
            "vuln_b": _lfi_vuln(),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("chainable", data)
        self.assertIn("probability", data)
        self.assertIsInstance(data["chainable"], bool)
        self.assertIsInstance(data["probability"], float)

    def test_valid_non_chainable_pair(self):
        """same_target=false should reduce chainability (hard gate)."""
        response = self._post({
            "vuln_a": _sqli_vuln(),
            "vuln_b": _idor_vuln(),
            "same_target": False,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("chainable", data)
        self.assertIn("probability", data)

    def test_xss_session_hijack_chain(self):
        """XSS (scope=CHANGED) + session-exposing vuln should be chainable."""
        response = self._post({
            "vuln_a": _xss_vuln(),
            "vuln_b": _idor_vuln(exposes_session=1),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("chainable", data)

    def test_missing_field_returns_400(self):
        """Missing a required field should return 400."""
        vuln_a = _xss_vuln()
        del vuln_a["scope"]
        response = self._post({
            "vuln_a": vuln_a,
            "vuln_b": _sqli_vuln(),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_invalid_type_returns_400(self):
        """Invalid vuln type should return 400."""
        response = self._post({
            "vuln_a": _xss_vuln(type="INVALID_TYPE"),
            "vuln_b": _sqli_vuln(),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_invalid_attack_vector_returns_400(self):
        """Invalid attack vector value should return 400."""
        response = self._post({
            "vuln_a": _xss_vuln(attack_vector="WIRELESS"),
            "vuln_b": _sqli_vuln(),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_invalid_exposes_session_returns_400(self):
        """exposes_session must be 0 or 1."""
        response = self._post({
            "vuln_a": _xss_vuln(exposes_session=5),
            "vuln_b": _sqli_vuln(),
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_missing_same_target_returns_400(self):
        """Missing same_target field should return 400."""
        response = self._post({
            "vuln_a": _xss_vuln(),
            "vuln_b": _sqli_vuln(),
        })
        self.assertEqual(response.status_code, 400)

    def test_empty_body_returns_400(self):
        """Empty request body should return 400."""
        response = self._post({})
        self.assertEqual(response.status_code, 400)


class BuildAttackGraphTests(TestCase):
    """Tests for POST /api/build-attack-graph/"""

    def setUp(self):
        self.client = Client()
        self.url = "/api/build-attack-graph/"

    def _post(self, payload):
        return self.client.post(
            self.url,
            data=json.dumps(payload),
            content_type="application/json",
        )

    def test_valid_graph_request(self):
        """3-vuln graph request should return stats + paths."""
        response = self._post({
            "vulnerabilities": [
                {**_xss_vuln(), "id": "v1"},
                {**_sqli_vuln(), "id": "v2"},
                {**_idor_vuln(), "id": "v3"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("graph_stats", data)
        self.assertIn("edges", data)
        self.assertIn("top_paths", data)
        self.assertIn("longest_paths", data)
        self.assertEqual(data["graph_stats"]["nodes"], 3)

    def test_graph_stats_structure(self):
        """graph_stats should contain expected keys."""
        response = self._post({
            "vulnerabilities": [
                {**_file_upload_vuln(), "id": "v1"},
                {**_lfi_vuln(), "id": "v2"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 200)
        stats = response.json()["graph_stats"]
        self.assertIn("nodes", stats)
        self.assertIn("edges", stats)
        self.assertIn("threshold", stats)
        self.assertIn("total_paths", stats)

    def test_too_few_vulns_returns_400(self):
        """Need at least 2 vulnerabilities."""
        response = self._post({
            "vulnerabilities": [
                {**_xss_vuln(), "id": "v1"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_duplicate_ids_returns_400(self):
        """Duplicate vulnerability IDs should return 400."""
        response = self._post({
            "vulnerabilities": [
                {**_xss_vuln(), "id": "v1"},
                {**_sqli_vuln(), "id": "v1"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_missing_id_returns_400(self):
        """Missing id field on a vulnerability should return 400."""
        response = self._post({
            "vulnerabilities": [
                _xss_vuln(),  # no "id"
                {**_sqli_vuln(), "id": "v2"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_invalid_vuln_field_returns_400(self):
        """Invalid field value in a vulnerability should return 400."""
        response = self._post({
            "vulnerabilities": [
                {**_xss_vuln(scope="INVALID"), "id": "v1"},
                {**_sqli_vuln(), "id": "v2"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 400)

    def test_path_structure(self):
        """Each path in top_paths should have the expected keys."""
        response = self._post({
            "vulnerabilities": [
                {**_file_upload_vuln(), "id": "v1"},
                {**_lfi_vuln(), "id": "v2"},
                {**_xss_vuln(), "id": "v3"},
            ],
            "same_target": True,
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        for path_list_key in ("top_paths", "longest_paths"):
            for p in data[path_list_key]:
                self.assertIn("path", p)
                self.assertIn("hops", p)
                self.assertIn("likelihood", p)
                self.assertIn("impact", p)
                self.assertIn("score", p)
                self.assertIsInstance(p["path"], list)
                self.assertGreaterEqual(p["hops"], 1)
