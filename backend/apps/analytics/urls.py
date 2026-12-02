from django.urls import path

from .views import (
    AnalyticsAnalystsView,
    AnalyticsGeoView,
    AnalyticsSummaryView,
    AnalyticsTopIPsView,
    AnalyticsTrendsView,
)

urlpatterns = [
    path("analytics/summary", AnalyticsSummaryView.as_view(), name="analytics-summary"),
    path("analytics/trends", AnalyticsTrendsView.as_view(), name="analytics-trends"),
    path("analytics/top-ips", AnalyticsTopIPsView.as_view(), name="analytics-top-ips"),
    path("analytics/geo", AnalyticsGeoView.as_view(), name="analytics-geo"),
    path("analytics/analysts", AnalyticsAnalystsView.as_view(), name="analytics-analysts"),
]
