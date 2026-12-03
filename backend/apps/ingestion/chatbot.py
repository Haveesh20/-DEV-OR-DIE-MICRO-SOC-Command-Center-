from apps.ingestion.services import get_user_activity_summary, get_user_logs

DEFAULT_SUGGESTIONS = [
    "What is the condition of my activity right now?",
    "How much has been solved?",
    "Show my recent suspicious logs",
    "Who is handling my open incidents?",
    "What remediation steps are recommended?",
]

ATTACK_KEYWORDS = {
    "BRUTE_FORCE": ("brute", "login", "password", "auth", "credential"),
    "SQLI": ("sqli", "sql", "injection", "database", "union"),
    "XSS": ("xss", "script", "cross-site", "cookie"),
    "PORT_SCAN": ("port", "scan", "recon", "syn", "tcp"),
    "ANOMALY_SPIKE": ("spike", "anomaly", "surge", "ddos", "flood"),
}


def _detect_attack_filter(text: str) -> str | None:
    for attack_type, keywords in ATTACK_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return attack_type
    return None


def generate_user_chatbot_reply(user, message: str, mongo_col=None) -> dict:
    """
    Answer questions from a signed-in USER strictly using their own system's
    captured logs, incident statuses, resolution progress, and playbooks.
    """
    text = (message or "").strip().lower()
    summary = get_user_activity_summary(user, mongo_col=mongo_col)
    system_id = summary["system_id"]
    inc_stats = summary["incidents"]
    cond = summary["condition_breakdown"]
    sev = summary["severity_breakdown"]
    total_logs = summary["total_logs"]

    metrics = {
        "system_id": system_id,
        "total_logs": total_logs,
        "monitored_logs": summary["monitored_logs"],
        "escalated_logs": summary["escalated_logs"],
        "incidents_total": inc_stats["total"],
        "incidents_open": inc_stats["open"],
        "incidents_in_progress": inc_stats["in_progress"],
        "incidents_resolved": inc_stats["resolved"],
        "solved_percentage": inc_stats["solved_percentage"],
    }

    if not text or any(w in text for w in ("hello", "hi ", "hey", "help", "what can you")):
        if text in ("hi", "hello", "hey") or "help" in text or "what can you" in text:
            reply = (
                f"Hello {user.username}! I monitor security logs captured from your system "
                f"(`{system_id}`).\n\n"
                f"Right now I see **{total_logs} log(s)** from `{system_id}` and "
                f"**{inc_stats['total']} escalated incident(s)** "
                f"({inc_stats['resolved']} solved, {inc_stats['active']} active).\n\n"
                "You can ask me:\n"
                "• What is the condition of my activity right now?\n"
                "• How much has been solved?\n"
                "• Show my recent suspicious logs\n"
                "• Who is working on my open incidents?\n"
                "• What remediation steps should I follow?"
            )
            return {
                "reply": reply,
                "intent": "greeting",
                "metrics": metrics,
                "suggestions": DEFAULT_SUGGESTIONS,
            }

    # 1. Specific attack type query
    attack_filter = _detect_attack_filter(text)
    if attack_filter and not any(w in text for w in ("remediat", "fix", "recommend", "protect")):
        logs_res = get_user_logs(
            user, attack_type=attack_filter, page=1, page_size=5, mongo_col=mongo_col
        )
        matching_incs = [
            i for i in summary["latest_incidents"] if i["attack_type"] == attack_filter
        ]
        solved_matching = sum(1 for i in matching_incs if i["status"] == "RESOLVED")
        lines = [
            f"For **{attack_filter}** activity on `{system_id}`:",
            f"• **Captured logs:** {logs_res['count']}",
            f"• **Escalated incidents:** {len(matching_incs)} ({solved_matching} solved)",
        ]
        for log in logs_res["results"][:3]:
            lines.append(
                f"  - `{log['source_ip']}` → `{log['target_endpoint']}` "
                f"[{log['severity']}] — **{log['condition']}**"
            )
        if not logs_res["results"]:
            lines.append("No logs of this type have been captured from your system.")
        return {
            "reply": "\n".join(lines),
            "intent": "attack_type_detail",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 2. Resolution / "How much has been solved?" / reopen tracking
    if any(
        w in text
        for w in (
            "solv",
            "resolv",
            "fix",
            "progress",
            "done",
            "complet",
            "percent",
            "how much",
            "reopen",
        )
    ):
        if inc_stats["total"] == 0:
            if total_logs == 0:
                reply = (
                    f"Your system (`{system_id}`) currently has **0 captured suspicious logs** "
                    "and **0 incidents** — there are no unresolved issues pending."
                )
            else:
                reply = (
                    f"Out of **{total_logs} log(s)** captured from `{system_id}`, "
                    "**0 escalated into security incidents** (all are in `MONITORED` status). "
                    "There are no open incidents to solve."
                )
        else:
            reopened_incs = [
                i for i in summary["latest_incidents"] if (i.get("reopen_count") or 0) > 0
            ]
            lines = [
                f"**Resolution Progress for `{system_id}`:**",
                f"• **Solved:** {inc_stats['resolved']} of {inc_stats['total']} incident(s) "
                f"(**{inc_stats['solved_percentage']}%**)",
                f"• **In Progress:** {inc_stats['in_progress']} incident(s) "
                "actively being handled by analysts",
                f"• **Open (Pending):** {inc_stats['open']} incident(s) awaiting triage",
                "",
                f"**Log-level condition breakdown ({total_logs} total logs):** "
                f"{cond['RESOLVED']} solved, {cond['IN_PROGRESS']} in progress, "
                f"{cond['OPEN']} open, {cond['MONITORED']} monitored.",
            ]
            if reopened_incs:
                total_reopens = sum(i.get("reopen_count", 0) for i in reopened_incs)
                lines.append(
                    f"• **Reopen Tracking:** {len(reopened_incs)} incident(s) reopened "
                    f"({total_reopens} total reopen event(s))."
                )
            resolved_items = [
                i for i in summary["latest_incidents"] if i["status"] == "RESOLVED"
            ]
            if resolved_items:
                latest_res = resolved_items[0]
                note = latest_res.get("resolution_notes") or "Contained and verified by SOC."
                reopen_note = (
                    f" (reopened {latest_res.get('reopen_count', 0)} time(s))"
                    if latest_res.get("reopen_count", 0) > 0
                    else ""
                )
                lines.append(
                    f"\nLatest solved: **{latest_res['title']}**{reopen_note} — _{note}_"
                )
            reply = "\n".join(lines)
        return {
            "reply": reply,
            "intent": "resolution_progress",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 3. Remediation / protection guidance
    remediation_terms = (
        "remediat",
        "mitigat",
        "recommend",
        "what should i do",
        "protect",
        "action",
    )
    if any(w in text for w in remediation_terms):
        incs = summary["latest_incidents"]
        playbooks = [i["remediation"] for i in incs if i.get("remediation")]
        if playbooks:
            pb = playbooks[0]
            steps = "\n".join(f"• {s}" for s in pb.get("immediate_steps", [])[:4])
            reply = (
                f"**Recommended Remediation for `{system_id}`** "
                f"({pb['owasp_category']} / {pb['mitre_technique']}):\n"
                f"{pb['summary']}\n\n**Immediate steps:**\n{steps}"
            )
        else:
            reply = (
                f"No active incident playbooks are triggered on `{system_id}` right now. "
                "Keep MFA enabled, review unusual login attempts, and restrict unused ports."
            )
        return {
            "reply": reply,
            "intent": "remediation_advice",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 4. Analyst / assignment / open incidents
    if any(w in text for w in ("analyst", "assign", "who", "open", "pending", "working")):
        active_incs = [
            i for i in summary["latest_incidents"] if i["status"] in ("OPEN", "IN_PROGRESS")
        ]
        if not active_incs:
            reply = (
                f"Good news — `{system_id}` has **no open or in-progress incidents** right now "
                f"({inc_stats['resolved']} resolved)."
            )
        else:
            lines = [f"**Active Incidents on `{system_id}` ({len(active_incs)}):**"]
            for inc in active_incs[:5]:
                assignee = inc.get("assigned_to_username") or "Unassigned (awaiting analyst)"
                lines.append(
                    f"• **{inc['title']}** [{inc['severity']}] — Status: **{inc['status']}**, "
                    f"Analyst: `{assignee}`"
                )
            reply = "\n".join(lines)
        return {
            "reply": reply,
            "intent": "analyst_assignment",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 5. Recent logs / suspicious activity list
    log_terms = ("log", "recent", "latest", "activity", "list", "show", "attack")
    cond_terms = ("condition", "status", "right now", "health")
    if any(w in text for w in log_terms) and not any(w in text for w in cond_terms):
        recent = summary["recent_logs"]
        if not recent:
            reply = f"No suspicious logs have been captured from `{system_id}` yet."
        else:
            lines = [f"**Latest Logs Captured from `{system_id}` ({total_logs} total):**"]
            for log in recent[:5]:
                lines.append(
                    f"• `{log['attack_type']}` ({log['severity']}) from `{log['source_ip']}` "
                    f"on `{log['target_endpoint']}` — **{log['condition_label']}**"
                )
            reply = "\n".join(lines)
        return {
            "reply": reply,
            "intent": "recent_logs",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 6. Severity / risk breakdown
    if any(w in text for w in ("sever", "critical", "high", "risk", "danger")):
        reply = (
            f"**Severity Breakdown for `{system_id}` ({total_logs} logs):**\n"
            f"• Critical: **{sev.get('CRITICAL', 0)}**\n"
            f"• High: **{sev.get('HIGH', 0)}**\n"
            f"• Medium: **{sev.get('MEDIUM', 0)}**\n"
            f"• Low: **{sev.get('LOW', 0)}**\n\n"
            f"Currently **{inc_stats['active']}** incident(s) are active and "
            f"**{inc_stats['resolved']}** are resolved."
        )
        return {
            "reply": reply,
            "intent": "severity_breakdown",
            "metrics": metrics,
            "suggestions": DEFAULT_SUGGESTIONS,
        }

    # 7. Default / "What is the condition of my activity right now?"
    if total_logs == 0 and inc_stats["total"] == 0:
        overall = "Clear — no suspicious activity has been captured from your system."
    elif inc_stats["open"] > 0:
        overall = (
            f"Attention Needed — {inc_stats['open']} open incident(s) awaiting triage "
            f"and {inc_stats['in_progress']} in progress."
        )
    elif inc_stats["in_progress"] > 0:
        overall = (
            "Under Investigation — SOC analysts are actively working on "
            f"{inc_stats['in_progress']} incident(s)."
        )
    elif inc_stats["total"] > 0 and inc_stats["resolved"] == inc_stats["total"]:
        overall = "All Resolved — 100% of escalated incidents on your system have been solved."
    else:
        overall = "Monitored — logs captured from your system have not escalated into incidents."

    reply = (
        f"**Current Activity Condition for `{system_id}`:** {overall}\n\n"
        f"• **Total Logs Captured:** {total_logs} "
        f"(Critical: {sev.get('CRITICAL', 0)}, High: {sev.get('HIGH', 0)}, "
        f"Medium: {sev.get('MEDIUM', 0)}, Low: {sev.get('LOW', 0)})\n"
        f"• **Incidents:** {inc_stats['total']} total — "
        f"{inc_stats['open']} Open, {inc_stats['in_progress']} In Progress, "
        f"{inc_stats['resolved']} Resolved (**{inc_stats['solved_percentage']}% solved**)\n"
        f"• **Log Conditions:** {cond['MONITORED']} monitored, {cond['OPEN']} open, "
        f"{cond['IN_PROGRESS']} in progress, {cond['RESOLVED']} resolved."
    )
    return {
        "reply": reply,
        "intent": "current_condition",
        "metrics": metrics,
        "suggestions": DEFAULT_SUGGESTIONS,
    }
