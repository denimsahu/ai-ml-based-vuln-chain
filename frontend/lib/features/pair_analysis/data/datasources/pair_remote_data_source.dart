import 'package:vuln_chain_app/core/api/api_client.dart';
import 'package:vuln_chain_app/core/api/api_config.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

/// Data source contract for pair analysis API calls.
abstract interface class PairRemoteDataSource {
  Future<PairPrediction> predictPair({
    required Vulnerability vulnA,
    required Vulnerability vulnB,
    required bool sameTarget,
  });
}

/// Concrete implementation calling the Django POST /api/predict-pair/ endpoint.
class PairRemoteDataSourceImpl implements PairRemoteDataSource {
  final ApiClient client;
  PairRemoteDataSourceImpl({required this.client});

  @override
  Future<PairPrediction> predictPair({
    required Vulnerability vulnA,
    required Vulnerability vulnB,
    required bool sameTarget,
  }) async {
    final response = await client.postParsed(
      ApiConfig.predictPair,
      body: {
        'vuln_a': vulnA.toJson(),
        'vuln_b': vulnB.toJson(),
        'same_target': sameTarget,
      },
    );

    return PairPrediction.fromJson(response as Map<String, dynamic>);
  }
}
