import 'package:flutter/material.dart';

/// All valid dropdown values for vulnerability fields and UI helpers.
///
/// These MUST match what the Django serializers accept (see backend/api/serializers.py).
class VulnConstants {
  // ── Vulnerability Types ─────────────────────────────────────────────────
  static const List<String> vulnTypes = [
    'XSS',
    'CSRF',
    'IDOR',
    'SQLi',
    'LFI',
    'File Upload',
    'SSRF',
    'Open Redirect',
    'Weak Session Handling',
  ];

  // ── CVSS v3.1 Sub-Metrics ──────────────────────────────────────────────
  static const List<String> attackVectors = [
    'PHYSICAL',
    'LOCAL',
    'ADJACENT_NETWORK',
    'NETWORK',
  ];

  static const List<String> attackComplexity = ['LOW', 'HIGH'];

  static const List<String> privilegesRequired = ['NONE', 'LOW', 'HIGH'];

  static const List<String> userInteraction = ['NONE', 'REQUIRED'];

  static const List<String> scope = ['UNCHANGED', 'CHANGED'];

  static const List<String> ciaLevels = ['NONE', 'LOW', 'HIGH'];

  // ── Non-CVSS Fields ────────────────────────────────────────────────────
  static const List<String> inputTypes = [
    'cookie',
    'parameter',
    'file',
    'header',
    'url',
  ];

  /// Max vulnerabilities the backend allows for graph construction.
  static const int maxGraphVulnerabilities = 20;

  /// Min vulnerabilities required for graph construction.
  static const int minGraphVulnerabilities = 2;

  static Color colorForType(String type) {
    return switch (type) {
      'XSS' => const Color(0xFFFF7043),
      'CSRF' => const Color(0xFFAB47BC),
      'IDOR' => const Color(0xFFFFCA28),
      'SQLi' => const Color(0xFF00E5FF),
      'LFI' => const Color(0xFF69F0AE),
      'File Upload' => const Color(0xFFFF5252),
      'SSRF' => const Color(0xFF26C6DA),
      'Open Redirect' => const Color(0xFFFFA726),
      'Weak Session Handling' => const Color(0xFFB39DDB),
      _ => const Color(0xFF90A4AE),
    };
  }

  static IconData iconForType(String type) {
    return switch (type) {
      'XSS' => Icons.code,
      'CSRF' => Icons.sync_problem,
      'IDOR' => Icons.vpn_key,
      'SQLi' => Icons.storage,
      'LFI' => Icons.folder_open,
      'File Upload' => Icons.upload_file,
      'SSRF' => Icons.dns,
      'Open Redirect' => Icons.open_in_new,
      'Weak Session Handling' => Icons.cookie,
      _ => Icons.bug_report,
    };
  }
}
