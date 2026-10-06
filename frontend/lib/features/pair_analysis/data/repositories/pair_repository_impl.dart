import 'package:fpdart/fpdart.dart';
import 'package:http/http.dart' as http;
import 'package:vuln_chain_app/core/constants/app_errors.dart';
import 'package:vuln_chain_app/core/error/exceptions.dart';
import 'package:vuln_chain_app/features/pair_analysis/data/datasources/pair_remote_data_source.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/repositories/pair_repository.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Concrete implementation that wraps data source calls in
/// try/catch → `Either<String, T>`, matching patient-rewards-app pattern.
class PairRepositoryImpl implements PairRepository {
  final PairRemoteDataSource remoteDataSource;

  PairRepositoryImpl({required this.remoteDataSource});

  @override
  Future<Either<String, PairPrediction>> predictPair({
    required Vulnerability vulnA,
    required Vulnerability vulnB,
    required bool sameTarget,
  }) async {
    try {
      final result = await remoteDataSource.predictPair(
        vulnA: vulnA,
        vulnB: vulnB,
        sameTarget: sameTarget,
      );
      return Right(result);
    } on ServerException catch (e) {
      return Left(e.message);
    } on http.ClientException {
      // Thrown by package:http when the backend is unreachable (connection refused, DNS, etc.).
      return const Left(AppErrors.connectionError);
    } catch (e) {
      return Left(e.toString());
    }
  }
}
