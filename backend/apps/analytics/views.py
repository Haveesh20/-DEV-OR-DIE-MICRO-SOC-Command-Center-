from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.permissions import IsAnalystOrAdmin
from apps.analytics.services import (
    compute_analyst_activity,
    compute_geo_distribution,
    compute_summary_metrics,
    compute_top_ips,
    compute_trends,
)


class AnalyticsSummaryView(APIView):
    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        return Response(compute_summary_metrics())


class AnalyticsTrendsView(APIView):
    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        range_param = request.query_params.get("range", "1h")
        if range_param not in ("1h", "24h"):
            range_param = "1h"
        return Response({"range": range_param, "buckets": compute_trends(range_param)})


class AnalyticsTopIPsView(APIView):
    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        try:
            limit = min(25, max(1, int(request.query_params.get("limit", 10))))
        except ValueError:
            limit = 10
        return Response({"results": compute_top_ips(limit=limit)})


class AnalyticsGeoView(APIView):
    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        return Response({"locations": compute_geo_distribution()})


class AnalyticsAnalystsView(APIView):
    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        return Response({"results": compute_analyst_activity()})
