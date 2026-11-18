import 'package:flutter/material.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:go_router/go_router.dart';
import 'package:vuln_chain_app/core/constants/app_strings.dart';
import 'package:vuln_chain_app/core/widgets/app_top_bar.dart';
import 'package:vuln_chain_app/core/widgets/responsive_layout.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_bloc.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_event.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_state.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/widgets/prediction_result_card.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_bloc.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_state.dart';

/// Page for selecting two vulnerabilities and predicting their chainability.
class PairAnalysisPage extends StatefulWidget {
  const PairAnalysisPage({super.key});

  @override
  State<PairAnalysisPage> createState() => _PairAnalysisPageState();
}

class _PairAnalysisPageState extends State<PairAnalysisPage> {
  Vulnerability? _selectedA;
  Vulnerability? _selectedB;

  @override
  void initState() {
    super.initState();
    // The bloc lives for the whole app, so clear the result from a previous visit.
    context.read<PairAnalysisBloc>().add(const PairAnalysisReset());
  }

  void _select(Vulnerability? next, {required bool isA}) {
    final previous = isA ? _selectedA : _selectedB;
    if (previous?.id == next?.id) return;
    setState(() => isA ? _selectedA = next : _selectedB = next);
    // A result shown for the old pair would be misleading for the new one.
    context.read<PairAnalysisBloc>().add(const PairAnalysisReset());
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    return Scaffold(
      appBar: const AppTopBar(
        title: AppStrings.pairAnalysis,
        subtitle: 'Bilateral ML Exploit Chaining Prediction',
        showBackButton: true,
      ),
      body: BlocBuilder<VulnerabilityBloc, VulnerabilityState>(
        builder: (context, vulnState) {
          final vulns = vulnState.vulnerabilities;

          if (vulns.length < 2) {
            return Center(
              child: ResponsiveContainer(
                maxWidth: 600,
                child: Container(
                  padding: const EdgeInsets.all(36),
                  decoration: BoxDecoration(
                    color: const Color(0xFF1B1B2C),
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(
                      color: Colors.white.withValues(alpha: 0.08),
                    ),
                  ),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        Icons.compare_arrows,
                        size: 56,
                        color: const Color(0xFF00E5FF).withValues(alpha: 0.4),
                      ),
                      const SizedBox(height: 18),
                      Text(
                        AppStrings.needTwoVulns,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.bold,
                        ),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 12),
                      const Text(
                        'Pair analysis computes whether exploit step A enables exploit step B based on trained decision boundaries.',
                        style: TextStyle(color: Colors.white54, fontSize: 13),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 24),
                      FilledButton.icon(
                        onPressed: () => context.push('/add-vulnerability'),
                        icon: const Icon(Icons.add),
                        label: const Text('Add Vulnerability'),
                        style: FilledButton.styleFrom(
                          backgroundColor: const Color(0xFF00E5FF),
                          foregroundColor: const Color(0xFF0D0D18),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            );
          }

          // Clear invalid selections if vulns were removed
          if (_selectedA != null && !vulns.any((v) => v.id == _selectedA!.id)) {
            _selectedA = null;
          }
          if (_selectedB != null && !vulns.any((v) => v.id == _selectedB!.id)) {
            _selectedB = null;
          }

          return ResponsiveContainer(
            maxWidth: 950,
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // ── Chaining Selector Panel ─────────────────────────────────
                  LayoutBuilder(
                    builder: (context, constraints) {
                      final isWide = constraints.maxWidth > 650;

                      final cardA = _buildSelectorCard(
                        theme: theme,
                        step: '1',
                        label: 'Source Vulnerability (Vuln A)',
                        value: _selectedA,
                        items: vulns,
                        excludeId: _selectedB?.id,
                        onChanged: (v) => _select(v, isA: true),
                        color: const Color(0xFF00E5FF),
                      );

                      final cardB = _buildSelectorCard(
                        theme: theme,
                        step: '2',
                        label: 'Target Vulnerability (Vuln B)',
                        value: _selectedB,
                        items: vulns,
                        excludeId: _selectedA?.id,
                        onChanged: (v) => _select(v, isA: false),
                        color: const Color(0xFF7C4DFF),
                      );

                      if (isWide) {
                        return Row(
                          crossAxisAlignment: CrossAxisAlignment.center,
                          children: [
                            Expanded(child: cardA),
                            Padding(
                              padding: const EdgeInsets.symmetric(horizontal: 16),
                              child: Container(
                                padding: const EdgeInsets.all(12),
                                decoration: BoxDecoration(
                                  color: Colors.white.withValues(alpha: 0.05),
                                  shape: BoxShape.circle,
                                  border: Border.all(
                                    color: const Color(0xFF00E5FF).withValues(alpha: 0.3),
                                  ),
                                ),
                                child: const Icon(
                                  Icons.arrow_forward,
                                  color: Color(0xFF00E5FF),
                                  size: 22,
                                ),
                              ),
                            ),
                            Expanded(child: cardB),
                          ],
                        );
                      }

                      return Column(
                        children: [
                          cardA,
                          const Padding(
                            padding: EdgeInsets.symmetric(vertical: 12),
                            child: Icon(Icons.arrow_downward, color: Color(0xFF00E5FF)),
                          ),
                          cardB,
                        ],
                      );
                    },
                  ),

                  const SizedBox(height: 24),

                  // ── Action Button ───────────────────────────────────────────
                  Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Container(
                          width: 320,
                          height: 52,
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(14),
                            boxShadow: (_selectedA != null && _selectedB != null)
                                ? [
                                    BoxShadow(
                                      color: const Color(0xFF00E5FF).withValues(alpha: 0.35),
                                      blurRadius: 20,
                                      offset: const Offset(0, 4),
                                    ),
                                  ]
                                : null,
                          ),
                          child: ElevatedButton.icon(
                            onPressed: (_selectedA == null || _selectedB == null)
                                ? null
                                : () => _predict(context, vulnState.sameTarget),
                            icon: const Icon(Icons.bolt, size: 22),
                            label: const Text(
                              'Predict Chainability',
                              style: TextStyle(
                                fontWeight: FontWeight.bold,
                                fontSize: 15,
                                letterSpacing: 0.5,
                              ),
                            ),
                            style: ElevatedButton.styleFrom(
                              backgroundColor: const Color(0xFF00E5FF),
                              foregroundColor: const Color(0xFF0D0D18),
                              disabledBackgroundColor: Colors.white.withValues(alpha: 0.08),
                              disabledForegroundColor: Colors.white30,
                              elevation: 0,
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(14),
                              ),
                            ),
                          ),
                        ),
                        if (_selectedA == null || _selectedB == null) ...[
                          const SizedBox(height: 10),
                          const Text(
                            'Select both Source and Target vulnerabilities to analyze',
                            style: TextStyle(color: Colors.white38, fontSize: 12),
                          ),
                        ],
                      ],
                    ),
                  ),

                  const SizedBox(height: 28),

                  // ── Prediction State & Results ──────────────────────────────
                  BlocBuilder<PairAnalysisBloc, PairAnalysisState>(
                    builder: (context, state) {
                      if (state is PairLoading) {
                        return Container(
                          padding: const EdgeInsets.all(32),
                          decoration: BoxDecoration(
                            color: const Color(0xFF1B1B2C),
                            borderRadius: BorderRadius.circular(18),
                          ),
                          child: const Center(
                            child: Column(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                CircularProgressIndicator(color: Color(0xFF00E5FF)),
                                SizedBox(height: 16),
                                Text(
                                  'Evaluating ML Exploit Feasibility...',
                                  style: TextStyle(color: Colors.white70),
                                ),
                              ],
                            ),
                          ),
                        );
                      }

                      if (state is PairLoaded) {
                        return Center(
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 550),
                            child: PredictionResultCard(prediction: state.prediction),
                          ),
                        );
                      }

                      if (state is PairError) {
                        return Container(
                          padding: const EdgeInsets.all(20),
                          decoration: BoxDecoration(
                            color: const Color(0xFFFF5252).withValues(alpha: 0.1),
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(
                              color: const Color(0xFFFF5252).withValues(alpha: 0.3),
                            ),
                          ),
                          child: Row(
                            children: [
                              const Icon(Icons.error_outline, color: Color(0xFFFF5252)),
                              const SizedBox(width: 14),
                              Expanded(
                                child: Text(
                                  state.message,
                                  style: const TextStyle(color: Color(0xFFFF5252)),
                                ),
                              ),
                            ],
                          ),
                        );
                      }

                      return const SizedBox.shrink();
                    },
                  ),

                  const SizedBox(height: 40),
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  void _predict(BuildContext context, bool sameTarget) {
    if (_selectedA == null || _selectedB == null) return;
    context.read<PairAnalysisBloc>().add(
          PredictPairRequested(
            vulnA: _selectedA!,
            vulnB: _selectedB!,
            sameTarget: sameTarget,
          ),
        );
  }

  Widget _buildSelectorCard({
    required ThemeData theme,
    required String step,
    required String label,
    required Vulnerability? value,
    required List<Vulnerability> items,
    required String? excludeId,
    required ValueChanged<Vulnerability?> onChanged,
    required Color color,
  }) {
    final filtered = items.where((v) => v.id != excludeId).toList();

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: const Color(0xFF1B1B2C),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: color.withValues(alpha: 0.3),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 24,
                height: 24,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.2),
                  shape: BoxShape.circle,
                ),
                child: Text(
                  step,
                  style: TextStyle(
                    color: color,
                    fontWeight: FontWeight.bold,
                    fontSize: 12,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  label,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.bold,
                    color: Colors.white70,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          DropdownButtonFormField<Vulnerability>(
            initialValue: value != null && filtered.contains(value) ? value : null,
            decoration: InputDecoration(
              hintText: 'Select vulnerability...',
              fillColor: const Color(0xFF2A2A3E),
              filled: true,
              contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(10),
                borderSide: BorderSide.none,
              ),
            ),
            dropdownColor: const Color(0xFF222234),
            isExpanded: true,
            items: filtered.map((vuln) {
              return DropdownMenuItem<Vulnerability>(
                value: vuln,
                child: Text(
                  '${vuln.type} (${vuln.id.length > 8 ? vuln.id.substring(0, 8) : vuln.id})',
                  style: const TextStyle(fontSize: 14),
                ),
              );
            }).toList(),
            onChanged: onChanged,
          ),
          if (value != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              decoration: BoxDecoration(
                color: Colors.black26,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                'Vector: ${value.attackVector} | Privs: ${value.privilegesRequired} | Input: ${value.inputType}',
                style: const TextStyle(fontSize: 11, color: Colors.white54),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
