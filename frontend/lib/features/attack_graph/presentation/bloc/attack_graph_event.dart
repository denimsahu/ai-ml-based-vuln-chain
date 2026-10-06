import 'package:equatable/equatable.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';

abstract class AttackGraphEvent extends Equatable {
  const AttackGraphEvent();

  @override
  List<Object?> get props => [];
}

/// Request building the full attack graph from the vulnerability list.
class BuildGraphRequested extends AttackGraphEvent {
  final List<Vulnerability> vulnerabilities;
  final bool sameTarget;

  const BuildGraphRequested({
    required this.vulnerabilities,
    required this.sameTarget,
  });

  @override
  List<Object?> get props => [vulnerabilities, sameTarget];
}
