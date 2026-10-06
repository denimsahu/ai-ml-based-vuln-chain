/// Centralized static UI strings.
class AppStrings {
  // ── App-wide ────────────────────────────────────────────────────────────
  static const String appTitle = 'VulnChain';
  static const String appSubtitle = 'ML-Based Vulnerability Chaining';

  // ── Navigation ──────────────────────────────────────────────────────────
  static const String vulnerabilities = 'Vulnerabilities';
  static const String pairAnalysis = 'Pair Analysis';
  static const String attackGraph = 'Attack Graph';

  // ── Vulnerability List ──────────────────────────────────────────────────
  static const String noVulnerabilities = 'No vulnerabilities added yet';
  static const String addVulnerabilityHint =
      'Tap + to add your first vulnerability';
  static const String addVulnerability = 'Add Vulnerability';
  static const String editVulnerability = 'Edit Vulnerability';
  static const String deleteVulnerability = 'Delete';
  static const String sameTarget = 'Same Target';
  static const String sameTargetHint =
      'All vulnerabilities target the same application';

  // ── Vulnerability Form ──────────────────────────────────────────────────
  static const String vulnType = 'Vulnerability Type';
  static const String attackVector = 'Attack Vector';
  static const String attackComplexity = 'Attack Complexity';
  static const String privilegesRequired = 'Privileges Required';
  static const String userInteraction = 'User Interaction';
  static const String scope = 'Scope';
  static const String confidentiality = 'Confidentiality';
  static const String integrity = 'Integrity';
  static const String availability = 'Availability';
  static const String exposesSession = 'Exposes Session';
  static const String inputType = 'Input Type';
  static const String save = 'Save';

  // ── Pair Analysis ──────────────────────────────────────────────────────
  static const String selectVulnA = 'Select Vulnerability A';
  static const String selectVulnB = 'Select Vulnerability B';
  static const String analyzePair = 'Analyze Pair';
  static const String chainable = 'Chainable';
  static const String notChainable = 'Not Chainable';
  static const String probability = 'Probability';
  static const String selectTwoVulns =
      'Select two different vulnerabilities to analyze';
  static const String needTwoVulns =
      'You need at least 2 vulnerabilities to analyze a pair';

  // ── Attack Graph ───────────────────────────────────────────────────────
  static const String buildGraph = 'Build Attack Graph';
  static const String graphStats = 'Graph Statistics';
  static const String topPaths = 'Top Paths';
  static const String longestPaths = 'Longest Paths';
  static const String nodes = 'Nodes';
  static const String edges = 'Edges';
  static const String threshold = 'Threshold';
  static const String totalPaths = 'Total Paths';
  static const String hops = 'Hops';
  static const String likelihood = 'Likelihood';
  static const String impact = 'Impact';
  static const String score = 'Score';
  static const String noPathsFound = 'No attack paths found';
  static const String needTwoVulnsForGraph =
      'You need at least 2 vulnerabilities to build an attack graph';

  // ── Common ─────────────────────────────────────────────────────────────
  static const String retry = 'Retry';
  static const String loading = 'Loading...';
}
