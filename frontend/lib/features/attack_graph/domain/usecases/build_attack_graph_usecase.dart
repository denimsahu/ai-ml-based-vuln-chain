import 'package:fpdart/fpdart.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/repositories/graph_repository.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Use case wrapping the graph repository call.
class BuildAttackGraphUseCase {
  final GraphRepository repository;

  BuildAttackGraphUseCase(this.repository);

  Future<Either<String, AttackGraphResult>> call({
    required List<Vulnerability> vulnerabilities,
    required bool sameTarget,
  }) async {
    return await repository.buildAttackGraph(
      vulnerabilities: vulnerabilities,
      sameTarget: sameTarget,
    );
  }
}
