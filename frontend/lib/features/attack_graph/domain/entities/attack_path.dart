/// Represents a single attack path returned by the backend.
class AttackPath {
  final List<String> path;
  final int hops;
  final double likelihood;
  final double impact;
  final double score;

  const AttackPath({
    required this.path,
    required this.hops,
    required this.likelihood,
    required this.impact,
    required this.score,
  });

  factory AttackPath.fromJson(Map<String, dynamic> json) {
    return AttackPath(
      path: (json['path'] as List<dynamic>).cast<String>(),
      hops: json['hops'] as int,
      likelihood: (json['likelihood'] as num).toDouble(),
      impact: (json['impact'] as num).toDouble(),
      score: (json['score'] as num).toDouble(),
    );
  }
}
