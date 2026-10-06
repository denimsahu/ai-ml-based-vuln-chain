import 'package:vuln_chain_app/core/api/api_client.dart';
import 'package:vuln_chain_app/core/api/api_config.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Data source contract for attack graph API calls.
abstract interface class GraphRemoteDataSource {
  Future<AttackGraphResult> buildAttackGraph({
    required List<Vulnerability> vulnerabilities,
    required bool sameTarget,
  });
}

/// Calls the Django POST /api/build-attack-graph/ endpoint.
class GraphRemoteDataSourceImpl implements GraphRemoteDataSource {
  final ApiClient client;
  GraphRemoteDataSourceImpl({required this.client});

  @override
  Future<AttackGraphResult> buildAttackGraph({
    required List<Vulnerability> vulnerabilities,
    required bool sameTarget,
  }) async {
    final response = await client.postParsed(
      ApiConfig.buildAttackGraph,
      body: {
        'vulnerabilities': vulnerabilities
            .map((v) => v.toJsonWithId())
            .toList(),
        'same_target': sameTarget,
      },
    );

    return AttackGraphResult.fromJson(response as Map<String, dynamic>);
  }
}
