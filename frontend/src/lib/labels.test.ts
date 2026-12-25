import { describe, expect, it } from "vitest";
import {
  alertKind,
  alertState,
  dnsLookups,
  forwardingCategory,
  messageOutcome,
  policyStatus,
  readinessStatus,
  runState,
  senderKind,
  severity,
  severityRank,
} from "./labels";

describe("labels", () => {
  it("names each state with a tone, and anything unknown neutrally", () => {
    expect(policyStatus("enforcing")).toEqual({ label: "Enforcing", tone: "good" });
    expect(policyStatus(null)).toEqual({ label: "No policy seen", tone: "neutral" });
    expect(policyStatus("enforcing", 100)).toEqual({ label: "Enforcing", tone: "good" });
    expect(policyStatus("enforcing", null)).toEqual({ label: "Enforcing", tone: "good" });
    expect(policyStatus("enforcing", 50)).toEqual({ label: "Enforcing pct=50", tone: "warn" });
    expect(policyStatus("partial", 20)).toEqual({ label: "Partly enforcing pct=20", tone: "warn" });
    expect(policyStatus("not_enforcing", 0)).toEqual({ label: "Not enforcing", tone: "bad" });
    expect(policyStatus(null, 50)).toEqual({ label: "No policy seen", tone: "neutral" });
    expect(readinessStatus("almost").tone).toBe("warn");
    expect(readinessStatus(undefined).label).toBe("No readiness yet");
    expect(alertKind("suspicious").label).toBe("Suspicious");
    expect(alertKind("odd")).toEqual({ label: "odd", tone: "neutral" });
    expect(alertState("resolved").tone).toBe("good");
    expect(alertState("odd").label).toBe("odd");
    expect(severity("problem").tone).toBe("bad");
    expect(severity("odd").label).toBe("odd");
    expect(runState("failed").label).toBe("Failed");
    expect(runState(null).label).toBe("Not yet");
    expect(runState("odd").label).toBe("odd");
    expect(messageOutcome("imported").tone).toBe("good");
    expect(messageOutcome("odd").label).toBe("odd");
  });

  it("orders severities worst first, unknown ones last", () => {
    expect(["info", "odd", "problem", "warning"].sort((a, b) => severityRank(a) - severityRank(b))).toEqual([
      "problem",
      "warning",
      "info",
      "odd",
    ]);
  });

  it("names sender kinds and forwarding categories", () => {
    expect(senderKind("esp")).toBe("Email service");
    expect(senderKind("odd")).toBe("odd");
    expect(forwardingCategory("dkim_broken")).toBe("DKIM broken in transit");
    expect(forwardingCategory("new_reason")).toBe("new reason");
  });

  it("names the lookups behind each part of a DNS check", () => {
    expect(dnsLookups("spf")).toBe("The SPF lookup");
    expect(dnsLookups("dkim")).toBe("The DKIM lookups");
    expect(dnsLookups("mail")).toBe("The MX, MTA-STS and TLS-RPT lookups");
    expect(dnsLookups("bimi")).toBe("The bimi lookup");
  });
});
