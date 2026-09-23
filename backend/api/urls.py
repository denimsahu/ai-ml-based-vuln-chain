from django.urls import path
from .views import HealthCheckView, PredictPairView, BuildAttackGraphView

urlpatterns = [
    path('health/', HealthCheckView.as_view(), name='health-check'),
    path('predict-pair/', PredictPairView.as_view(), name='predict-pair'),
    path('build-attack-graph/', BuildAttackGraphView.as_view(), name='build-attack-graph'),
]