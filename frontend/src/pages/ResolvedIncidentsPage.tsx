import { useCallback } from "react";

import { ResolvedIncidentsView } from "../components/incidents/ResolvedIncidentsView";
import { api } from "../services/api";

export function ResolvedIncidentsPage() {
  const fetchStaffResolved = useCallback(
    (filters: { severity?: string; attack_type?: string; reopened_only?: boolean }) =>
      api.listIncidents({ status: "RESOLVED", ...filters }),
    [],
  );

  return (
    <ResolvedIncidentsView
      title="Resolved Incidents Archive"
      subtitle="Completed incidents with full resolution notes, timings, audit history, and reopen tracking."
      backTo="/incidents"
      backLabel="← Active Incident Queue"
      emptyLinkTo="/incidents"
      emptyLinkLabel="View Active Incident Queue"
      allowStaffActions
      fetchIncidents={fetchStaffResolved}
    />
  );
}
