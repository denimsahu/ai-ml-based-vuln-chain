import 'package:equatable/equatable.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';

abstract class PairAnalysisState extends Equatable {
  const PairAnalysisState();

  @override
  List<Object?> get props => [];
}

class PairInitial extends PairAnalysisState {
  const PairInitial();
}

class PairLoading extends PairAnalysisState {
  const PairLoading();
}

class PairLoaded extends PairAnalysisState {
  final PairPrediction prediction;

  const PairLoaded({required this.prediction});

  @override
  List<Object?> get props => [prediction.chainable, prediction.probability];
}

class PairError extends PairAnalysisState {
  final String message;

  const PairError({required this.message});

  @override
  List<Object?> get props => [message];
}
