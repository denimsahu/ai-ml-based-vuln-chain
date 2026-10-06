import 'package:fpdart/fpdart.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Domain-layer contract for pair analysis operations.
abstract interface class PairRepository {
  Future<Either<String, PairPrediction>> predictPair({
    required Vulnerability vulnA,
    required Vulnerability vulnB,
    required bool sameTarget,
  });
}
