import { Bot, Send, Sparkles, User as UserIcon } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";

import { api, ApiError } from "../../services/api";
import type { ChatbotReply } from "../../types/soc";

interface ChatMessage {
  id: string;
  sender: "user" | "bot";
  text: string;
  timestamp: string;
  metrics?: ChatbotReply["metrics"];
}

const INITIAL_SUGGESTIONS = [
  "What is the condition of my activity right now?",
  "How much has been solved?",
  "Show my recent suspicious logs",
  "Who is handling my open incidents?",
  "What remediation steps are recommended?",
];

function renderFormattedLine(line: string) {
  const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return (
        <strong key={idx} className="font-semibold text-slate-100">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code
          key={idx}
          className="rounded bg-slate-800 px-1 py-0.5 font-mono text-[11px] text-cyan-300"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

export function UserChatbotPanel({
  username,
  systemId,
  fullHeight = false,
}: {
  username: string;
  systemId: string;
  fullHeight?: boolean;
}) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      sender: "bot",
      text: `Hi **${username}**! I am your SOC Sentinel Assistant for system \`${systemId}\`. Ask me about your captured logs, current activity condition, or how many incidents have been solved.`,
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);
  const [suggestions, setSuggestions] = useState<string[]>(INITIAL_SUGGESTIONS);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({
      top: scrollRef.current.scrollHeight,
      behavior: "smooth",
    });
  }, [messages]);

  const sendQuestion = async (question: string) => {
    const trimmed = question.trim();
    if (!trimmed || sending) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      sender: "user",
      text: trimmed,
      timestamp: new Date().toLocaleTimeString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setSending(true);

    try {
      const res = await api.askChatbot(trimmed);
      const botMsg: ChatMessage = {
        id: `b-${Date.now()}`,
        sender: "bot",
        text: res.reply,
        timestamp: new Date().toLocaleTimeString(),
        metrics: res.metrics,
      };
      setMessages((prev) => [...prev, botMsg]);
      if (res.suggestions?.length) {
        setSuggestions(res.suggestions);
      }
    } catch (err) {
      const errText =
        err instanceof ApiError ? err.message : "Could not reach SOC chatbot service.";
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          sender: "bot",
          text: `Sorry, I encountered an error: ${errText}`,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    sendQuestion(input);
  };

  return (
    <div
      className={`flex flex-col rounded-xl border border-slate-800 bg-slate-900/70 ${
        fullHeight ? "h-[calc(100vh-11rem)]" : "h-[600px]"
      }`}
    >
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-slate-100">Activity Assistant</div>
            <div className="text-[11px] text-slate-400">
              Scoped to <span className="font-mono text-emerald-300">{systemId}</span>
            </div>
          </div>
        </div>
        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
          <Sparkles className="h-3 w-3" />
          Live Data
        </span>
      </div>

      {/* Messages */}
      <div ref={scrollRef} className="flex-1 space-y-3 overflow-y-auto p-4 text-xs">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex gap-2.5 ${msg.sender === "user" ? "justify-end" : "justify-start"}`}
          >
            {msg.sender === "bot" && (
              <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-400">
                <Bot className="h-3.5 w-3.5" />
              </div>
            )}
            <div
              className={`max-w-[85%] rounded-xl px-3.5 py-2.5 leading-relaxed ${
                msg.sender === "user"
                  ? "bg-cyan-500/20 text-cyan-100 border border-cyan-500/30"
                  : "bg-slate-950/80 text-slate-300 border border-slate-800"
              }`}
            >
              <div className="space-y-1">
                {msg.text.split("\n").map((line, i) => (
                  <div key={i} className={line === "" ? "h-1.5" : ""}>
                    {renderFormattedLine(line)}
                  </div>
                ))}
              </div>
              {msg.metrics && (
                <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-slate-800 pt-2 text-[10px] text-slate-400">
                  <span className="rounded bg-slate-900 px-2 py-0.5 font-mono">
                    Logs: {msg.metrics.total_logs}
                  </span>
                  <span className="rounded bg-slate-900 px-2 py-0.5 font-mono">
                    Incidents: {msg.metrics.incidents_total}
                  </span>
                  <span className="rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-emerald-300">
                    Solved: {msg.metrics.incidents_resolved}/{msg.metrics.incidents_total} (
                    {msg.metrics.solved_percentage}%)
                  </span>
                </div>
              )}
              <div className="mt-1 text-[10px] text-slate-500">{msg.timestamp}</div>
            </div>
            {msg.sender === "user" && (
              <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/20 text-cyan-300">
                <UserIcon className="h-3.5 w-3.5" />
              </div>
            )}
          </div>
        ))}
        {sending && (
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Bot className="h-3.5 w-3.5 animate-pulse text-emerald-400" />
            <span>Checking your system logs & incident status...</span>
          </div>
        )}
      </div>

      {/* Quick Prompts */}
      <div className="flex flex-wrap gap-1.5 border-t border-slate-800/80 px-4 py-2">
        {suggestions.slice(0, 3).map((q) => (
          <button
            key={q}
            type="button"
            disabled={sending}
            onClick={() => sendQuestion(q)}
            className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-50"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Input */}
      <form onSubmit={handleSubmit} className="flex gap-2 border-t border-slate-800 p-3">
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask: What is the condition of my activity right now?"
          className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-emerald-500"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-40"
        >
          <Send className="h-3.5 w-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
