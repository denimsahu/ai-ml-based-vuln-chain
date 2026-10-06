import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/usecases/predict_pair_usecase.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_event.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_state.dart';

class PairAnalysisBloc extends Bloc<PairAnalysisEvent, PairAnalysisState> {
  final PredictPairUseCase predictPairUseCase;

  PairAnalysisBloc({required this.predictPairUseCase})
      : super(const PairInitial()) {
    on<PredictPairRequested>(_onPredictPair);
  }

  Future<void> _onPredictPair(
    PredictPairRequested event,
    Emitter<PairAnalysisState> emit,
  ) async {
    emit(const PairLoading());

    final result = await predictPairUseCase(
      vulnA: event.vulnA,
      vulnB: event.vulnB,
      sameTarget: event.sameTarget,
    );

    result.fold(
      (error) => emit(PairError(message: error)),
      (prediction) => emit(PairLoaded(prediction: prediction)),
    );
  }
}
