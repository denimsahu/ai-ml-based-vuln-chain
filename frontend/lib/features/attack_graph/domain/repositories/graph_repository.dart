import 'package:fpdart/fpdart.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Domain-layer contract for attack graph operations.
abstract interface class GraphRepository {
  Future<Either<String, AttackGraphResult>> buildAttackGraph({
    required List<Vulnerability> vulnerabilities,
    required bool sameTarget,
  });
}
