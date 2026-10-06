/// Centralized error message constants.
class AppErrors {
  // ── API Errors ──────────────────────────────────────────────────────────
  static const String serverError =
      'Something went wrong on our end. Please try again later.';
  static const String connectionError =
      'Unable to connect to the server. Is the backend running?';
  static const String predictPairError = 'Failed to predict vulnerability pair';
  static const String buildGraphError = 'Failed to build attack graph';

  // ── Validation Errors ──────────────────────────────────────────────────
  static const String fieldRequired = 'This field is required';
  static const String selectDifferentVulns =
      'Please select two different vulnerabilities';
  static const String notEnoughVulns =
      'At least 2 vulnerabilities are required';
  static const String tooManyVulns =
      'Maximum 20 vulnerabilities allowed';
}
