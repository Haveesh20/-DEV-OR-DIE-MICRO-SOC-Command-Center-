import { useCallback } from "react";

import { useAuth } from "../app/authContext";
import { ResolvedIncidentsView } from "../components/incidents/ResolvedIncidentsView";
import { api } from "../services/api";

export function UserResolvedIncidentsPage() {
  const { user } = useAuth();
  const systemId = user?.system_id || `sys-${user?.username || "me"}`;

  const fetchUserResolved = useCallback(
    (filters: { severity?: string; attack_type?: string; reopened_only?: boolean }) =>
      api.getMyResolvedIncidents(filters),
    [],
  );

  return (
    <ResolvedIncidentsView
      title="My Resolved Incidents Archive"
      subtitle={`Resolved threats captured from your system (${systemId}), including full resolution notes and reopen tracking history.`}
      backTo="/my-activity"
      backLabel="← Back to My System Logs"
      emptyLinkTo="/my-activity"
      emptyLinkLabel="View My System Activity"
      allowStaffActions={false}
      fetchIncidents={fetchUserResolved}
    />
  );
}
