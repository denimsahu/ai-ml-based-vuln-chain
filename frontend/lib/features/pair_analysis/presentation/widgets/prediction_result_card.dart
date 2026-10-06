import 'package:flutter/material.dart';
import 'package:vuln_chain_app/core/theme/app_theme.dart';
import 'package:vuln_chain_app/features/pair_analysis/domain/entities/pair_prediction.dart';

/// Displays the result of a pair prediction with visual emphasis.
class PredictionResultCard extends StatelessWidget {
  final PairPrediction prediction;

  const PredictionResultCard({super.key, required this.prediction});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isChainable = prediction.chainable;
    final color =
        isChainable ? AppTheme.chainableColor : AppTheme.notChainableColor;
    final percentage = (prediction.probability * 100).toStringAsFixed(1);

    return Container(
      margin: const EdgeInsets.all(16),
      padding: const EdgeInsets.all(24),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.3), width: 1.5),
      ),
      child: Column(
        children: [
          // Status icon
          Container(
            width: 64,
            height: 64,
            decoration: BoxDecoration(
              color: color.withValues(alpha: 0.15),
              shape: BoxShape.circle,
            ),
            child: Icon(
              isChainable ? Icons.link : Icons.link_off,
              color: color,
              size: 32,
            ),
          ),
          const SizedBox(height: 16),

          // Label
          Text(
            isChainable ? 'CHAINABLE' : 'NOT CHAINABLE',
            style: theme.textTheme.headlineMedium?.copyWith(
              color: color,
              fontWeight: FontWeight.bold,
              letterSpacing: 2,
            ),
          ),
          const SizedBox(height: 12),

          // Probability
          Text(
            '$percentage%',
            style: theme.textTheme.headlineLarge?.copyWith(
              color: color,
              fontSize: 48,
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            'ML Confidence',
            style: theme.textTheme.bodyMedium?.copyWith(
              color: color.withValues(alpha: 0.7),
            ),
          ),
        ],
      ),
    );
  }
}
