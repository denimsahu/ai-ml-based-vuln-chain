import 'package:get_it/get_it.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:vuln_chain_app/core/api/api_client.dart';
import 'package:vuln_chain_app/features/attack_graph/data/datasources/graph_remote_data_source.dart';
import 'package:vuln_chain_app/features/attack_graph/data/repositories/graph_repository_impl.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/repositories/graph_repository.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/usecases/build_attack_graph_usecase.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_bloc.dart';
import 'package:vuln_chain_app/features/pair_analysis/data/datasources/pair_remote_data_source.dart';
import 'package:vuln_chain_app/features/pair_analysis/data/repositories/pair_repository_impl.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/repositories/pair_repository.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/usecases/predict_pair_usecase.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_bloc.dart';
import 'package:vuln_chain_app/features/vulnerability/data/datasources/vulnerability_local_data_source.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_bloc.dart';

final GetIt sl = GetIt.instance;

Future<void> init() async {
  // ── Local Storage ───────────────────────────────────────────────────────────
  final sharedPreferences = await SharedPreferences.getInstance();
  sl.registerLazySingleton<SharedPreferences>(() => sharedPreferences);

  // ── Network / Core ──────────────────────────────────────────────────────────
  sl.registerLazySingleton<ApiClient>(() => ApiClient());

  // ── Feature: Vulnerability ──────────────────────────────────────────────────
  final vulnDataSource =
      VulnerabilityLocalDataSourceImpl(prefs: sharedPreferences);
  sl.registerLazySingleton<VulnerabilityLocalDataSource>(() => vulnDataSource);

  final initialVulns = await vulnDataSource.getSavedVulnerabilities();
  final initialSameTarget = await vulnDataSource.getSameTarget();

  sl.registerLazySingleton<VulnerabilityBloc>(
    () => VulnerabilityBloc(
      localDataSource: sl<VulnerabilityLocalDataSource>(),
      initialVulnerabilities: initialVulns,
      initialSameTarget: initialSameTarget,
    ),
  );

  // ── Feature: Pair Analysis ──────────────────────────────────────────────────
  sl.registerLazySingleton<PairRemoteDataSource>(
    () => PairRemoteDataSourceImpl(client: sl<ApiClient>()),
  );
  sl.registerLazySingleton<PairRepository>(
    () => PairRepositoryImpl(remoteDataSource: sl<PairRemoteDataSource>()),
  );
  sl.registerLazySingleton<PredictPairUseCase>(
    () => PredictPairUseCase(sl<PairRepository>()),
  );
  sl.registerFactory<PairAnalysisBloc>(
    () => PairAnalysisBloc(predictPairUseCase: sl<PredictPairUseCase>()),
  );

  // ── Feature: Attack Graph ───────────────────────────────────────────────────
  sl.registerLazySingleton<GraphRemoteDataSource>(
    () => GraphRemoteDataSourceImpl(client: sl<ApiClient>()),
  );
  sl.registerLazySingleton<GraphRepository>(
    () => GraphRepositoryImpl(remoteDataSource: sl<GraphRemoteDataSource>()),
  );
  sl.registerLazySingleton<BuildAttackGraphUseCase>(
    () => BuildAttackGraphUseCase(sl<GraphRepository>()),
  );
  sl.registerFactory<AttackGraphBloc>(
    () => AttackGraphBloc(buildAttackGraphUseCase: sl<BuildAttackGraphUseCase>()),
  );
}
