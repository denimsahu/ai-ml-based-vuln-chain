import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/usecases/predict_pair_usecase.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_event.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_state.dart';

class PairAnalysisBloc extends Bloc<PairAnalysisEvent, PairAnalysisState> {
  final PredictPairUseCase predictPairUseCase;

  /// Bumped on every request and reset, so a response that arrives after the
  /// selection has changed is dropped instead of being shown for the new pair.
  int _requestId = 0;

  PairAnalysisBloc({required this.predictPairUseCase})
      : super(const PairInitial()) {
    on<PredictPairRequested>(_onPredictPair);
    on<PairAnalysisReset>(_onReset);
  }

  Future<void> _onPredictPair(
    PredictPairRequested event,
    Emitter<PairAnalysisState> emit,
  ) async {
    final requestId = ++_requestId;
    emit(const PairLoading());

    final result = await predictPairUseCase(
      vulnA: event.vulnA,
      vulnB: event.vulnB,
      sameTarget: event.sameTarget,
    );

    if (requestId != _requestId) return;

    result.fold(
      (error) => emit(PairError(message: error)),
      (prediction) => emit(PairLoaded(prediction: prediction)),
    );
  }

  void _onReset(PairAnalysisReset event, Emitter<PairAnalysisState> emit) {
    _requestId++;
    emit(const PairInitial());
  }
}
