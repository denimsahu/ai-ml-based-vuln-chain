import 'package:fpdart/fpdart.dart';
import 'package:http/http.dart' as http;
import 'package:vuln_chain_app/core/constants/app_errors.dart';
import 'package:vuln_chain_app/core/error/exceptions.dart';
import 'package:vuln_chain_app/features/attack_graph/data/datasources/graph_remote_data_source.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/repositories/graph_repository.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Concrete implementation wrapping data source in try/catch → Either.
class GraphRepositoryImpl implements GraphRepository {
  final GraphRemoteDataSource remoteDataSource;

  GraphRepositoryImpl({required this.remoteDataSource});

  @override
  Future<Either<String, AttackGraphResult>> buildAttackGraph({
    required List<Vulnerability> vulnerabilities,
    required bool sameTarget,
  }) async {
    try {
      final result = await remoteDataSource.buildAttackGraph(
        vulnerabilities: vulnerabilities,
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
