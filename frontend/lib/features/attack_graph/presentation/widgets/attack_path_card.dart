import 'package:flutter/material.dart';
import 'package:vuln_chain_app/core/constants/app_strings.dart';
import 'package:vuln_chain_app/core/constants/vuln_constants.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_path.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/widgets/vulnerability_details_dialog.dart';

/// Renders a single attack path with readable vulnerability names,
/// info (i) buttons, and clickable detailed vulnerability cards.
class AttackPathCard extends StatelessWidget {
  final AttackPath attackPath;
  final int index;
  final Map<String, Vulnerability>? vulnerabilityMap;

  const AttackPathCard({
    super.key,
    required this.attackPath,
    required this.index,
    this.vulnerabilityMap,
  });

  Color _scoreColor(double score) {
    if (score >= 0.7) return const Color(0xFF69F0AE); // Green
    if (score >= 0.5) return const Color(0xFFFFD740); // Yellow
    return const Color(0xFFFF5252); // Red
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scoreColor = _scoreColor(attackPath.score);

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF1B1B2C),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: Colors.white.withValues(alpha: 0.08),
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.25),
            blurRadius: 10,
            offset: const Offset(0, 4),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // ── Header: Rank + Hop Count + Score Badge ────────────────────
          Row(
            children: [
              Container(
                width: 32,
                height: 32,
                decoration: BoxDecoration(
                  color: scoreColor.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Center(
                  child: Text(
                    '#${index + 1}',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: scoreColor,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Text(
                '${attackPath.hops} ${attackPath.hops == 1 ? 'hop' : 'hops'} exploit chain',
                style: const TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.bold,
                  color: Colors.white,
                ),
              ),
              const Spacer(),
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 4,
                ),
                decoration: BoxDecoration(
                  color: scoreColor.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(
                    color: scoreColor.withValues(alpha: 0.3),
                  ),
                ),
                child: Text(
                  'Score: ${attackPath.score.toStringAsFixed(3)}',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: scoreColor,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),

          const SizedBox(height: 18),

          // ── Exploit Path Chain (Readable Names & Info Buttons) ────────
          _buildPathChain(context, theme),

          const SizedBox(height: 18),

          // ── Metrics Row ──────────────────────────────────────────────
          Row(
            children: [
              _buildMetric(
                theme,
                label: AppStrings.likelihood,
                value: (attackPath.likelihood * 100).toStringAsFixed(1),
                suffix: '%',
              ),
              const SizedBox(width: 24),
              _buildMetric(
                theme,
                label: AppStrings.impact,
                value: (attackPath.impact * 100).toStringAsFixed(1),
                suffix: '%',
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildPathChain(BuildContext context, ThemeData theme) {
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: Row(
        children: List.generate(attackPath.path.length * 2 - 1, (i) {
          if (i.isEven) {
            // Node
            final nodeIndex = i ~/ 2;
            final nodeId = attackPath.path[nodeIndex];
            final vuln = vulnerabilityMap?[nodeId];

            return _buildNodeChip(context, nodeId, vuln);
          } else {
            // Arrow
            return Padding(
              padding: const EdgeInsets.symmetric(horizontal: 6),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Container(
                    width: 12,
                    height: 1.5,
                    color: const Color(0xFF00E5FF).withValues(alpha: 0.4),
                  ),
                  const Icon(
                    Icons.arrow_forward_ios,
                    size: 11,
                    color: Color(0xFF00E5FF),
                  ),
                ],
              ),
            );
          }
        }),
      ),
    );
  }

  Widget _buildNodeChip(BuildContext context, String nodeId, Vulnerability? vuln) {
    final typeName = vuln?.type ?? 'Vulnerability';
    final shortId = vuln != null
        ? (vuln.id.length > 6 ? vuln.id.substring(0, 6) : vuln.id)
        : (nodeId.length > 8 ? nodeId.substring(0, 8) : nodeId);
    final typeColor = vuln != null
        ? VulnConstants.colorForType(vuln.type)
        : const Color(0xFF00E5FF);

    final tooltipMsg = vuln != null
        ? '${vuln.type} (#$shortId)\nVector: ${vuln.attackVector} | Input: ${vuln.inputType} | Privs: ${vuln.privilegesRequired}\nClick to view full details'
        : 'Node ID: $nodeId';

    return Tooltip(
      message: tooltipMsg,
      waitDuration: const Duration(milliseconds: 300),
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          onTap: vuln != null
              ? () => VulnerabilityDetailsDialog.show(context, vuln)
              : null,
          borderRadius: BorderRadius.circular(10),
          hoverColor: typeColor.withValues(alpha: 0.15),
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: typeColor.withValues(alpha: 0.12),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                color: typeColor.withValues(alpha: 0.4),
                width: 1.2,
              ),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(
                  vuln != null
                      ? VulnConstants.iconForType(vuln.type)
                      : Icons.security,
                  size: 15,
                  color: typeColor,
                ),
                const SizedBox(width: 8),
                Text(
                  typeName,
                  style: TextStyle(
                    color: Colors.white,
                    fontWeight: FontWeight.bold,
                    fontSize: 13,
                    letterSpacing: 0.3,
                  ),
                ),
                const SizedBox(width: 6),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1.5),
                  decoration: BoxDecoration(
                    color: Colors.black26,
                    borderRadius: BorderRadius.circular(4),
                  ),
                  child: Text(
                    '#$shortId',
                    style: TextStyle(
                      color: typeColor,
                      fontFamily: 'monospace',
                      fontSize: 10,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                // (i) info button
                Container(
                  padding: const EdgeInsets.all(2),
                  decoration: BoxDecoration(
                    color: Colors.white.withValues(alpha: 0.1),
                    shape: BoxShape.circle,
                  ),
                  child: const Icon(
                    Icons.info_outline,
                    size: 13,
                    color: Colors.white70,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildMetric(
    ThemeData theme, {
    required String label,
    required String value,
    required String suffix,
  }) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(
          '$label: ',
          style: const TextStyle(
            color: Colors.white54,
            fontSize: 13,
          ),
        ),
        Text(
          '$value$suffix',
          style: const TextStyle(
            color: Colors.white,
            fontWeight: FontWeight.bold,
            fontSize: 13,
          ),
        ),
      ],
    );
  }
}
