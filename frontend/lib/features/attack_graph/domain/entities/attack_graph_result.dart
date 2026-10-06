import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_path.dart';

/// The full response from the build-attack-graph endpoint.
class AttackGraphResult {
  final GraphStats graphStats;
  final List<GraphEdge> edges;
  final List<AttackPath> topPaths;
  final List<AttackPath> longestPaths;

  const AttackGraphResult({
    required this.graphStats,
    required this.edges,
    required this.topPaths,
    required this.longestPaths,
  });

  factory AttackGraphResult.fromJson(Map<String, dynamic> json) {
    return AttackGraphResult(
      graphStats: GraphStats.fromJson(
        json['graph_stats'] as Map<String, dynamic>,
      ),
      edges: (json['edges'] as List<dynamic>)
          .map((e) => GraphEdge.fromJson(e as Map<String, dynamic>))
          .toList(),
      topPaths: (json['top_paths'] as List<dynamic>)
          .map((e) => AttackPath.fromJson(e as Map<String, dynamic>))
          .toList(),
      longestPaths: (json['longest_paths'] as List<dynamic>)
          .map((e) => AttackPath.fromJson(e as Map<String, dynamic>))
          .toList(),
    );
  }
}

/// Summary statistics for the attack graph.
class GraphStats {
  final int nodes;
  final int edges;
  final double threshold;
  final int totalPaths;

  const GraphStats({
    required this.nodes,
    required this.edges,
    required this.threshold,
    required this.totalPaths,
  });

  factory GraphStats.fromJson(Map<String, dynamic> json) {
    return GraphStats(
      nodes: json['nodes'] as int,
      edges: json['edges'] as int,
      threshold: (json['threshold'] as num).toDouble(),
      totalPaths: json['total_paths'] as int,
    );
  }
}

/// A directed edge in the attack graph.
class GraphEdge {
  final String source;
  final String target;
  final double probability;

  const GraphEdge({
    required this.source,
    required this.target,
    required this.probability,
  });

  factory GraphEdge.fromJson(Map<String, dynamic> json) {
    return GraphEdge(
      source: json['source'] as String,
      target: json['target'] as String,
      probability: (json['probability'] as num).toDouble(),
    );
  }
}
