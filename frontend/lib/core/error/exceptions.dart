/// Base exception class for all app-level exceptions.
abstract class AppException implements Exception {
  final String message;
  const AppException(this.message);

  @override
  String toString() => message;
}

/// Thrown when a backend API call returns a non-2xx status code.
class ServerException extends AppException {
  const ServerException(super.message);
}
