import 'package:flutter/material.dart';
import 'package:flutter_bloc/flutter_bloc.dart';
import 'package:vuln_chain_app/core/constants/app_strings.dart';
import 'package:vuln_chain_app/core/di/injection_container.dart' as di;
import 'package:vuln_chain_app/core/router/app_router.dart';
import 'package:vuln_chain_app/core/theme/app_theme.dart';
import 'package:vuln_chain_app/features/attack_graph/presentation/bloc/attack_graph_bloc.dart';
import 'package:vuln_chain_app/features/pair_analysis/presentation/bloc/pair_analysis_bloc.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_bloc.dart';
import 'package:vuln_chain_app/features/vulnerability/presentation/bloc/vulnerability_event.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await di.init();
  di.sl<VulnerabilityBloc>().add(const LoadSavedVulnerabilitiesEvent());
  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MultiBlocProvider(
      providers: [
        BlocProvider<VulnerabilityBloc>.value(
          value: di.sl<VulnerabilityBloc>(),
        ),
        BlocProvider<PairAnalysisBloc>(
          create: (_) => di.sl<PairAnalysisBloc>(),
        ),
        BlocProvider<AttackGraphBloc>(
          create: (_) => di.sl<AttackGraphBloc>(),
        ),
      ],
      child: MaterialApp.router(
        title: AppStrings.appTitle,
        debugShowCheckedModeBanner: false,
        theme: AppTheme.darkTheme,
        routerConfig: router,
      ),
    );
  }
}
