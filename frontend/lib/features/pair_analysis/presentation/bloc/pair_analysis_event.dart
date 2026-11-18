import 'package:equatable/equatable.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

abstract class PairAnalysisEvent extends Equatable {
  const PairAnalysisEvent();

  @override
  List<Object?> get props => [];
}

/// Request prediction for a pair of vulnerabilities.
class PredictPairRequested extends PairAnalysisEvent {
  final Vulnerability vulnA;
  final Vulnerability vulnB;
  final bool sameTarget;

  const PredictPairRequested({
    required this.vulnA,
    required this.vulnB,
    required this.sameTarget,
  });

  @override
  List<Object?> get props => [vulnA, vulnB, sameTarget];
}

/// Clear any previous result, e.g. when the page opens or the selection changes.
class PairAnalysisReset extends PairAnalysisEvent {
  const PairAnalysisReset();
}
