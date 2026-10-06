import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/usecases/build_attack_graph_usecase.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_event.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_state.dart';

class AttackGraphBloc extends Bloc<AttackGraphEvent, AttackGraphState> {
  final BuildAttackGraphUseCase buildAttackGraphUseCase;

  AttackGraphBloc({required this.buildAttackGraphUseCase})
      : super(const GraphInitial()) {
    on<BuildGraphRequested>(_onBuildGraph);
  }

  Future<void> _onBuildGraph(
    BuildGraphRequested event,
    Emitter<AttackGraphState> emit,
  ) async {
    emit(const GraphLoading());

    final result = await buildAttackGraphUseCase(
      vulnerabilities: event.vulnerabilities,
      sameTarget: event.sameTarget,
    );

    result.fold(
      (error) => emit(GraphError(message: error)),
      (graphResult) => emit(GraphLoaded(result: graphResult)),
    );
  }
}
