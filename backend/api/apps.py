from django.apps import AppConfig
import logging

logger = logging.getLogger(__name__)


class ApiConfig(AppConfig):
    name = 'api'
    default_auto_field = 'django.db.models.BigAutoField'

    def ready(self):
        """
        Triggered once at Django startup. Importing ml_service here
        ensures the model is loaded before the first request arrives.
        """
        from . import ml_service  # noqa: F401
        if ml_service.is_model_loaded():
            logger.info("API app ready — ML model loaded successfully.")
        else:
            logger.warning("API app ready — ML model FAILED to load!")
