/// Result of a pair chainability prediction from the ML backend.
class PairPrediction {
  final bool chainable;
  final double probability;

  const PairPrediction({
    required this.chainable,
    required this.probability,
  });

  factory PairPrediction.fromJson(Map<String, dynamic> json) {
    return PairPrediction(
      chainable: json['chainable'] as bool,
      probability: (json['probability'] as num).toDouble(),
    );
  }
}
