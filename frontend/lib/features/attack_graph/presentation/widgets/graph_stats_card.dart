import 'package:flutter/material.dart';
import 'package:vuln_chain_app/core/constants/app_strings.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_graph_result.dart';

/// Displays graph statistics (nodes, edges, threshold, total paths) in a desktop cyber card.
class GraphStatsCard extends StatelessWidget {
  final GraphStats stats;

  const GraphStatsCard({super.key, required this.stats});

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF1B1B2C),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: Colors.white.withValues(alpha: 0.08),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.analytics_outlined, size: 18, color: Color(0xFF00E5FF)),
              const SizedBox(width: 8),
              Text(
                AppStrings.graphStats.toUpperCase(),
                style: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 1.2,
                  color: Color(0xFF00E5FF),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              _buildStatItem(
                theme,
                icon: Icons.circle_outlined,
                label: AppStrings.nodes,
                value: stats.nodes.toString(),
                color: const Color(0xFF00E5FF),
              ),
              _buildStatItem(
                theme,
                icon: Icons.trending_flat,
                label: AppStrings.edges,
                value: stats.edges.toString(),
                color: const Color(0xFF7C4DFF),
              ),
              _buildStatItem(
                theme,
                icon: Icons.tune,
                label: AppStrings.threshold,
                value: stats.threshold.toString(),
                color: const Color(0xFFFFCA28),
              ),
              _buildStatItem(
                theme,
                icon: Icons.route,
                label: AppStrings.totalPaths,
                value: stats.totalPaths.toString(),
                color: const Color(0xFF69F0AE),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildStatItem(
    ThemeData theme, {
    required IconData icon,
    required String label,
    required String value,
    required Color color,
  }) {
    return Expanded(
      child: Container(
        margin: const EdgeInsets.symmetric(horizontal: 4),
        padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 8),
        decoration: BoxDecoration(
          color: Colors.white.withValues(alpha: 0.03),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
            color: Colors.white.withValues(alpha: 0.04),
          ),
        ),
        child: Column(
          children: [
            Icon(icon, color: color, size: 20),
            const SizedBox(height: 6),
            Text(
              value,
              style: TextStyle(
                color: color,
                fontWeight: FontWeight.bold,
                fontSize: 20,
              ),
            ),
            const SizedBox(height: 2),
            Text(
              label,
              style: const TextStyle(
                color: Colors.white54,
                fontSize: 12,
              ),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      ),
    );
  }
}
