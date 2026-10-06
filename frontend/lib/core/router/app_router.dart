import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/pages/attack_graph_page.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/pages/pair_analysis_page.dart';
import 'package:vuln_chain_app/features/vulnerability/domain/entities/vulnerability.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/pages/add_edit_vulnerability_page.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/pages/vulnerability_list_page.dart';

final GoRouter router = GoRouter(
  initialLocation: '/',
  errorBuilder: (context, state) => Scaffold(
    appBar: AppBar(title: const Text('Error')),
    body: Center(
      child: Text('Page not found: ${state.uri.toString()}'),
    ),
  ),
  routes: [
    GoRoute(
      path: '/',
      builder: (context, state) => const VulnerabilityListPage(),
    ),
    GoRoute(
      path: '/add-vulnerability',
      builder: (context, state) => const AddEditVulnerabilityPage(),
    ),
    GoRoute(
      path: '/edit-vulnerability',
      builder: (context, state) => AddEditVulnerabilityPage(
        existingVulnerability: state.extra as Vulnerability?,
      ),
    ),
    GoRoute(
      path: '/pair-analysis',
      builder: (context, state) => const PairAnalysisPage(),
    ),
    GoRoute(
      path: '/attack-graph',
      builder: (context, state) => const AttackGraphPage(),
    ),
  ],
);
