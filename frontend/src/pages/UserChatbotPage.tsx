import { useAuth } from "../app/authContext";
import { UserChatbotPanel } from "../components/chat/UserChatbotPanel";

export function UserChatbotPage() {
  const { user } = useAuth();
  const systemId = user?.system_id || `sys-${user?.username || "me"}`;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">Security Activity Chatbot</h1>
        <p className="text-sm text-slate-400">
          Ask questions about your system&apos;s logs, current threat condition, and solved progress.
        </p>
      </div>
      <UserChatbotPanel
        username={user?.username || "user"}
        systemId={systemId}
        fullHeight
      />
    </div>
  );
}
