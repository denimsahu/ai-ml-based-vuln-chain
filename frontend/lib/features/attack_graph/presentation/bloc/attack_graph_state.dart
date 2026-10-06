import 'package:equatable/equatable.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';

abstract class AttackGraphState extends Equatable {
  const AttackGraphState();

  @override
  List<Object?> get props => [];
}

class GraphInitial extends AttackGraphState {
  const GraphInitial();
}

class GraphLoading extends AttackGraphState {
  const GraphLoading();
}

class GraphLoaded extends AttackGraphState {
  final AttackGraphResult result;

  const GraphLoaded({required this.result});

  @override
  List<Object?> get props => [result];
}

class GraphError extends AttackGraphState {
  final String message;

  const GraphError({required this.message});

  @override
  List<Object?> get props => [message];
}
