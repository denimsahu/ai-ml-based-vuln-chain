import 'package:flutter/material.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:go_router/go_router.dart';
import 'package:vuln_chain_app/core/constants/app_strings.dart';
import 'package:vuln_chain_app/core/widgets/app_top_bar.dart';
import 'package:vuln_chain_app/core/widgets/responsive_layout.dart';
import 'package:vuln_chain_app/features/attack_graph/domain/entities/attack_path.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_bloc.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_event.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_state.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/widgets/attack_path_card.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/widgets/graph_stats_card.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_bloc.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_state.dart';

/// Page displaying the attack graph results with tabbed top/longest paths tailored for Web & Desktop.
class AttackGraphPage extends StatefulWidget {
  const AttackGraphPage({super.key});

  @override
  State<AttackGraphPage> createState() => _AttackGraphPageState();
}

class _AttackGraphPageState extends State<AttackGraphPage>
    with SingleTickerProviderStateMixin {
  late TabController _tabController;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);

    WidgetsBinding.instance.addPostFrameCallback((_) {
      _triggerBuild();
    });
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

  void _triggerBuild() {
    final vulnState = context.read<VulnerabilityBloc>().state;
    if (vulnState.vulnerabilities.length >= 2) {
      context.read<AttackGraphBloc>().add(
            BuildGraphRequested(
              vulnerabilities: vulnState.vulnerabilities,
              sameTarget: vulnState.sameTarget,
            ),
          );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppTopBar(
        title: AppStrings.attackGraph,
        subtitle: 'Multi-Hop Kill Chain Synthesis & Graph Traversal',
        showBackButton: true,
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            tooltip: 'Rebuild Graph',
            onPressed: _triggerBuild,
          ),
        ],
      ),
      body: BlocBuilder<VulnerabilityBloc, VulnerabilityState>(
        builder: (context, vulnState) {
          if (vulnState.vulnerabilities.length < 2) {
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
                        Icons.account_tree_outlined,
                        size: 56,
                        color: const Color(0xFF7C4DFF).withValues(alpha: 0.4),
                      ),
                      const SizedBox(height: 18),
                      Text(
                        AppStrings.needTwoVulnsForGraph,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.bold,
                        ),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 12),
                      const Text(
                        'Graph construction links exploit stages across your vulnerability inventory to identify multi-hop penetration routes.',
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

          return BlocBuilder<AttackGraphBloc, AttackGraphState>(
            builder: (context, state) {
              if (state is GraphLoading) {
                return Center(
                  child: ResponsiveContainer(
                    maxWidth: 500,
                    child: Container(
                      padding: const EdgeInsets.all(36),
                      decoration: BoxDecoration(
                        color: const Color(0xFF1B1B2C),
                        borderRadius: BorderRadius.circular(18),
                      ),
                      child: const Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          CircularProgressIndicator(color: Color(0xFF00E5FF)),
                          SizedBox(height: 18),
                          Text(
                            'Synthesizing Attack Graph & Traversal Paths...',
                            style: TextStyle(color: Colors.white70, fontWeight: FontWeight.w500),
                            textAlign: TextAlign.center,
                          ),
                        ],
                      ),
                    ),
                  ),
                );
              }

              if (state is GraphError) {
                return Center(
                  child: ResponsiveContainer(
                    maxWidth: 600,
                    child: Container(
                      padding: const EdgeInsets.all(28),
                      decoration: BoxDecoration(
                        color: const Color(0xFFFF5252).withValues(alpha: 0.1),
                        borderRadius: BorderRadius.circular(18),
                        border: Border.all(
                          color: const Color(0xFFFF5252).withValues(alpha: 0.3),
                        ),
                      ),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.error_outline, color: Color(0xFFFF5252), size: 48),
                          const SizedBox(height: 16),
                          Text(
                            state.message,
                            style: const TextStyle(color: Color(0xFFFF5252)),
                            textAlign: TextAlign.center,
                          ),
                          const SizedBox(height: 20),
                          OutlinedButton.icon(
                            onPressed: _triggerBuild,
                            icon: const Icon(Icons.refresh),
                            label: const Text(AppStrings.retry),
                            style: OutlinedButton.styleFrom(
                              foregroundColor: const Color(0xFFFF5252),
                              side: const BorderSide(color: Color(0xFFFF5252)),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                );
              }

              if (state is GraphLoaded) {
                final result = state.result;

                return ResponsiveContainer(
                  maxWidth: 1100,
                  padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
                  child: Column(
                    children: [
                      // ── Stats Summary Card ────────────────────────────────
                      GraphStatsCard(stats: result.graphStats),

                      const SizedBox(height: 16),

                      // ── Modern Tab Selector ───────────────────────────────
                      Container(
                        decoration: BoxDecoration(
                          color: const Color(0xFF161626),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(
                            color: Colors.white.withValues(alpha: 0.08),
                          ),
                        ),
                        child: TabBar(
                          controller: _tabController,
                          indicatorSize: TabBarIndicatorSize.tab,
                          indicator: BoxDecoration(
                            color: const Color(0xFF00E5FF).withValues(alpha: 0.15),
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: const Color(0xFF00E5FF).withValues(alpha: 0.4),
                            ),
                          ),
                          labelColor: const Color(0xFF00E5FF),
                          unselectedLabelColor: Colors.white60,
                          tabs: [
                            Tab(
                              child: Row(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  const Icon(Icons.star_outline, size: 18),
                                  const SizedBox(width: 8),
                                  Text(
                                    '${AppStrings.topPaths} (${result.topPaths.length})',
                                    style: const TextStyle(fontWeight: FontWeight.bold),
                                  ),
                                ],
                              ),
                            ),
                            Tab(
                              child: Row(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  const Icon(Icons.timeline, size: 18),
                                  const SizedBox(width: 8),
                                  Text(
                                    '${AppStrings.longestPaths} (${result.longestPaths.length})',
                                    style: const TextStyle(fontWeight: FontWeight.bold),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),

                      const SizedBox(height: 16),

                      // ── Tab Views ─────────────────────────────────────────
                      Expanded(
                        child: TabBarView(
                          controller: _tabController,
                          children: [
                            _buildPathList(
                              result.topPaths,
                              'No top attack paths found above threshold',
                              theme,
                              {for (var v in vulnState.vulnerabilities) v.id: v},
                            ),
                            _buildPathList(
                              result.longestPaths,
                              'No multi-hop attack paths found',
                              theme,
                              {for (var v in vulnState.vulnerabilities) v.id: v},
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                );
              }

              return const SizedBox.shrink();
            },
          );
        },
      ),
    );
  }

  Widget _buildPathList(
    List<AttackPath> paths,
    String emptyMessage,
    ThemeData theme,
    Map<String, Vulnerability> vulnMap,
  ) {
    if (paths.isEmpty) {
      return Center(
        child: Container(
          padding: const EdgeInsets.all(32),
          decoration: BoxDecoration(
            color: const Color(0xFF1B1B2C),
            borderRadius: BorderRadius.circular(16),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.route,
                size: 48,
                color: theme.colorScheme.primary.withValues(alpha: 0.3),
              ),
              const SizedBox(height: 12),
              Text(
                emptyMessage,
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: Colors.white54,
                ),
              ),
            ],
          ),
        ),
      );
    }

    return ListView.builder(
      padding: const EdgeInsets.only(bottom: 24),
      itemCount: paths.length,
      itemBuilder: (context, index) {
        return Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: AttackPathCard(
            attackPath: paths[index],
            index: index,
            vulnerabilityMap: vulnMap,
          ),
        );
      },
    );
  }
}
