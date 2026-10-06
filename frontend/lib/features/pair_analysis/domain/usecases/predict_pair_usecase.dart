import 'package:fpdart/fpdart.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/repositories/pair_repository.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Thin use case wrapper around [PairRepository.predictPair].
class PredictPairUseCase {
  final PairRepository repository;

  PredictPairUseCase(this.repository);

  Future<Either<String, PairPrediction>> call({
    required Vulnerability vulnA,
    required Vulnerability vulnB,
    required bool sameTarget,
  }) async {
    return await repository.predictPair(
      vulnA: vulnA,
      vulnB: vulnB,
      sameTarget: sameTarget,
    );
  }
}
