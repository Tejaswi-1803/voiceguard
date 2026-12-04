(() => {
  "use strict";

  const PAGE_SIZE = 50;
  const state = {
    auditEntries: [],
    auditLimit: PAGE_SIZE,
    auditOffset: 0,
    auditLoading: false,
    healthErrors: 0,
    selectedCallId: "",
    gatewayAuditEntries: [],
    gatewayAuditLimit: 50,
    gatewayAuditOffset: 0,
    gatewayAuditTotal: 0,
    gatewayAuditLoading: false,
    gatewayPolicies: [],
    monitorEntries: [],
    monitorInterval: null,
    monitorActive: false,
    dryRunEnabled: false,
    deletingPolicyId: "",
    auditDebounce: null,
  };

  const elements = {
    status: document.querySelector("#system-status"),
    connectionMessage: document.querySelector("#connection-message"),
    currentTime: document.querySelector("#current-time"),
    refreshAll: document.querySelector("#refresh-all"),
    refreshAudit: document.querySelector("#refresh-audit"),
    auditRows: document.querySelector("#audit-rows"),
    auditSearch: document.querySelector("#audit-search"),
    decisionFilter: document.querySelector("#decision-filter"),
    eventTypeFilter: document.querySelector("#event-type-filter"),
    resultCount: document.querySelector("#audit-result-count"),
    auditPageNote: document.querySelector("#audit-page-note"),
    auditPrevious: document.querySelector("#audit-previous"),
    auditNext: document.querySelector("#audit-next"),
    exportAudit: document.querySelector("#export-audit"),
    callForm: document.querySelector("#call-lookup-form"),
    callIdInput: document.querySelector("#call-id-input"),
    callState: document.querySelector("#call-state"),
    callDetails: document.querySelector("#call-details"),
    timeline: document.querySelector("#event-timeline"),
    gatewayToast: document.querySelector("#gateway-toast"),
    gatewayAuditRows: document.querySelector("#gateway-audit-rows"),
    gatewayAuditSearch: document.querySelector("#gateway-search"),
    gatewayAuditStart: document.querySelector("#gateway-audit-start"),
    gatewayAuditEnd: document.querySelector("#gateway-audit-end"),
    gatewaySeverityFilter: document.querySelector("#gateway-severity-filter"),
    gatewayActionFilter: document.querySelector("#gateway-action-filter"),
    gatewayDirectionFilter: document.querySelector("#gateway-direction-filter"),
    gatewayAuditCount: document.querySelector("#gateway-audit-count"),
    gatewayAuditPage: document.querySelector("#gateway-audit-page"),
    gatewayAuditPrevious: document.querySelector("#gateway-audit-previous"),
    gatewayAuditNext: document.querySelector("#gateway-audit-next"),
    policyList: document.querySelector("#policy-list"),
    policyDialog: document.querySelector("#policy-dialog"),
    policyForm: document.querySelector("#policy-form"),
    deletePolicyDialog: document.querySelector("#delete-policy-dialog"),
    inspectForm: document.querySelector("#gateway-inspect-form"),
    inspectContent: document.querySelector("#gateway-content"),
    inspectSubmit: document.querySelector("#inspect-submit"),
    inspectionResult: document.querySelector("#inspection-result"),
    monitorRows: document.querySelector("#monitor-rows"),
    analyticsStart: document.querySelector("#analytics-start"),
    analyticsEnd: document.querySelector("#analytics-end"),
    analyticsGrouping: document.querySelector("#analytics-grouping"),
  };

  function element(tagName, className, text) {
    const node = document.createElement(tagName);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function formatTimestamp(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "medium",
    }).format(date);
  }

  function updateClock() {
    elements.currentTime.textContent = new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "medium",
    }).format(new Date());
  }

  async function fetchJson(url, options) {
    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      ...options,
    });
    if (!response.ok) {
      let detail = `Request failed (${response.status})`;
      try {
        const body = await response.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch {
        // Keep the HTTP status message when the server does not return JSON.
      }
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    if (response.status === 204) return null;
    return response.json();
  }

  function setBackendStatus(online, message) {
    const indicator = elements.status;
    indicator.classList.toggle("is-offline", !online);
    indicator.classList.toggle("is-checking", false);
    indicator.querySelector("span:last-child").textContent = online
      ? "System online"
      : "Backend unavailable";
    document.querySelector("#health-indicator").className = online
      ? "health-indicator"
      : "health-indicator is-offline";
    document.querySelector("#health-indicator").textContent = online
      ? "Operational"
      : "Unavailable";
    document.querySelector("#health-api").textContent = online
      ? "Available"
      : "Unavailable";
    document.querySelector("#health-api").className = online ? "value-good" : "value-bad";
    if (online) {
      document.querySelector("#health-last-check").textContent = formatTimestamp(
        new Date().toISOString(),
      );
      elements.connectionMessage.hidden = true;
      elements.connectionMessage.textContent = "";
    } else {
      state.healthErrors += 1;
      document.querySelector("#health-errors").textContent = String(state.healthErrors);
      elements.connectionMessage.textContent =
        message || "Unable to reach the VoiceGuard backend. Check the service and retry.";
      elements.connectionMessage.hidden = false;
    }
  }

  async function loadHealth() {
    try {
      const health = await fetchJson("/health");
      if (health.status !== "ok") {
        throw new Error(`Unexpected health status: ${String(health.status)}`);
      }
      setBackendStatus(true);
    } catch (error) {
      setBackendStatus(false, `Backend health check failed: ${error.message}`);
    }
  }

  function setAuditLoading(loading) {
    state.auditLoading = loading;
    elements.refreshAudit.disabled = loading;
    elements.auditPrevious.disabled = loading || state.auditOffset === 0;
    elements.auditNext.disabled = loading || state.auditEntries.length < state.auditLimit;
    if (loading) {
      elements.auditRows.replaceChildren(
        element("tr", "", undefined),
      );
      const row = elements.auditRows.firstElementChild;
      const cell = element("td", "table-message", "Loading audit entries…");
      cell.colSpan = 7;
      row.append(cell);
      elements.resultCount.textContent = "Loading audit entries…";
    }
  }

  function renderMetrics() {
    const allowed = state.auditEntries.filter((entry) => entry.decision === "ALLOW").length;
    const blocked = state.auditEntries.filter((entry) => entry.decision === "BLOCK").length;
    document.querySelector("#metric-allowed").textContent = String(allowed);
    document.querySelector("#metric-blocked").textContent = String(blocked);
    document.querySelector("#threat-blocked").textContent = String(blocked);
    document.querySelector("#overview-scope").textContent =
      `Current API page · ${state.auditEntries.length} entries`;
    document.querySelector(".threat-gauge").setAttribute(
      "aria-label",
      "Threat score unavailable: the API does not provide a score.",
    );
  }

  function filteredAuditEntries() {
    const query = elements.auditSearch.value.trim().toLowerCase();
    const selectedType = elements.eventTypeFilter.value;
    return state.auditEntries.filter((entry) => {
      if (selectedType && entry.entry_type !== selectedType) return false;
      if (!query) return true;
      const searchable = [
        entry.audit_id,
        entry.event_id,
        entry.call_id,
        entry.entry_type,
        entry.decision,
        entry.reason,
        entry.sequence,
        entry.timestamp,
      ]
        .join(" ")
        .toLowerCase();
      return searchable.includes(query);
    });
  }

  function populateEntryTypeFilter() {
    const previousValue = elements.eventTypeFilter.value;
    const entryTypes = [...new Set(state.auditEntries.map((entry) => entry.entry_type))]
      .filter(Boolean)
      .sort();
    elements.eventTypeFilter.replaceChildren(
      new Option("All available types", ""),
      ...entryTypes.map((entryType) => new Option(entryType, entryType)),
    );
    if (entryTypes.includes(previousValue)) {
      elements.eventTypeFilter.value = previousValue;
    }
  }

  function renderAudit() {
    const entries = filteredAuditEntries();
    elements.auditRows.replaceChildren();

    if (entries.length === 0) {
      const row = element("tr");
      const cell = element(
        "td",
        "table-message",
        state.auditEntries.length
          ? "No audit entries match the current search or filters."
          : "No audit entries are available.",
      );
      cell.colSpan = 7;
      row.append(cell);
      elements.auditRows.append(row);
    } else {
      const fragment = document.createDocumentFragment();
      entries.forEach((entry) => {
        const row = document.createElement("tr");
        const timeCell = document.createElement("td");
        const time = document.createElement("time");
        time.dateTime = entry.timestamp || "";
        time.textContent = formatTimestamp(entry.timestamp);
        timeCell.append(time);

        const eventCell = element("td", "mono", entry.event_id);
        const callCell = document.createElement("td");
        const callButton = element("button", "call-id-button", entry.call_id);
        callButton.type = "button";
        callButton.dataset.callId = entry.call_id;
        callButton.title = `Inspect call ${entry.call_id}`;
        callCell.append(callButton);

        const typeCell = element("td", "mono", entry.entry_type || "—");
        const toolCell = element("td", "", "—");
        toolCell.title = "Tool name is not included in the audit API response.";

        const decisionCell = document.createElement("td");
        const badge = element(
          "span",
          `decision-badge ${entry.decision === "ALLOW" ? "allow" : "block"}`,
          entry.decision,
        );
        decisionCell.append(badge);

        const reasonCell = element("td", "", entry.reason || "—");
        row.append(timeCell, eventCell, callCell, typeCell, toolCell, decisionCell, reasonCell);
        fragment.append(row);
      });
      elements.auditRows.append(fragment);
    }

    elements.resultCount.textContent =
      `${entries.length} shown · ${state.auditEntries.length} on this API page`;
    const first = state.auditEntries.length ? state.auditOffset + 1 : 0;
    const last = state.auditOffset + state.auditEntries.length;
    elements.auditPageNote.textContent =
      `Showing entries ${first}–${last} · latest first · API page size ${state.auditLimit}`;
    elements.auditPrevious.disabled = state.auditLoading || state.auditOffset === 0;
    elements.auditNext.disabled =
      state.auditLoading || state.auditEntries.length < state.auditLimit;
    renderMetrics();
  }

  async function loadAudit() {
    if (state.auditLoading) return;
    setAuditLoading(true);
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(state.auditOffset),
    });
    if (elements.decisionFilter.value) {
      params.set("decision", elements.decisionFilter.value);
    }
    try {
      const response = await fetchJson(`/audit?${params.toString()}`);
      if (!Array.isArray(response.items)) {
        throw new Error("The audit response does not contain an items list.");
      }
      state.auditEntries = response.items;
      state.auditLimit = response.limit;
      state.auditOffset = response.offset;
      populateEntryTypeFilter();
      renderAudit();
      if (state.selectedCallId) {
        renderTimeline(state.selectedCallId);
        renderCallCounts(state.selectedCallId);
      }
    } catch (error) {
      state.auditEntries = [];
      elements.auditRows.replaceChildren();
      const row = element("tr");
      const cell = element("td", "table-message", `Could not load audit logs: ${error.message}`);
      cell.colSpan = 7;
      row.append(cell);
      elements.auditRows.append(row);
      elements.resultCount.textContent = "Audit data unavailable";
      elements.auditPageNote.textContent = "Retry with Refresh logs.";
      renderMetrics();
    } finally {
      state.auditLoading = false;
      elements.refreshAudit.disabled = false;
      elements.auditPrevious.disabled = state.auditOffset === 0;
      elements.auditNext.disabled = state.auditEntries.length < state.auditLimit;
    }
  }

  function createCallStat(label, value) {
    const stat = element("div", "call-stat");
    stat.append(element("span", "", label), element("strong", "", value));
    return stat;
  }

  function renderCallCounts(callId) {
    const stats = elements.callDetails.querySelector(".call-stats");
    if (!stats || callId !== state.selectedCallId) return;
    const entries = state.auditEntries.filter((entry) => entry.call_id === callId);
    const allowed = entries.filter((entry) => entry.decision === "ALLOW").length;
    const blocked = entries.filter((entry) => entry.decision === "BLOCK").length;
    stats.replaceChildren(
      createCallStat("Loaded audit events", String(entries.length)),
      createCallStat("Allowed on this page", String(allowed)),
      createCallStat("Blocked on this page", String(blocked)),
    );
  }

  function renderTimeline(callId) {
    elements.timeline.replaceChildren();
    const entries = state.auditEntries
      .filter((entry) => entry.call_id === callId)
      .slice()
      .reverse();

    if (entries.length === 0) {
      elements.timeline.append(
        element(
          "li",
          "timeline-empty",
          "No events for this call are present on the currently loaded audit page.",
        ),
      );
      return;
    }

    entries.forEach((entry) => {
      const item = element(
        "li",
        `timeline-item ${entry.decision === "BLOCK" ? "block" : "allow"}`,
      );
      const marker = element("span", "timeline-marker");
      marker.setAttribute("aria-hidden", "true");
      const content = element("div", "timeline-content");
      const title = element("div", "timeline-title");
      title.append(
        element("span", "", entry.entry_type || "Audit entry"),
        element("span", `decision-badge ${entry.decision === "ALLOW" ? "allow" : "block"}`, entry.decision),
      );
      const meta = element(
        "p",
        "timeline-meta",
        `Event ${entry.event_id} · Sequence ${entry.sequence} · ${formatTimestamp(entry.timestamp)}`,
      );
      const reason = element("p", "timeline-reason", entry.reason || "No reason provided.");
      content.append(title, meta, reason);
      item.append(marker, content);
      elements.timeline.append(item);
    });
  }

  function renderCall(call) {
    state.selectedCallId = call.call_id;
    elements.callState.replaceChildren();
    elements.callDetails.hidden = false;
    elements.callDetails.replaceChildren();

    const summary = element("div", "call-summary");
    const identity = element("div");
    identity.append(
      element("strong", "", call.call_id),
      element("small", "", `Current state · next sequence ${call.next_sequence}`),
    );
    const status = element(
      "span",
      `call-status ${call.status === "ENDED" ? "ended" : ""}`,
      call.status,
    );
    summary.append(identity, status);

    const stats = element("div", "call-stats");
    stats.append(
      createCallStat("Next sequence", String(call.next_sequence)),
      createCallStat("Consent", call.consent_active ? "Active" : "Inactive"),
      createCallStat("Audit events on page", "0"),
    );

    const details = document.createElement("details");
    const detailSummary = element("summary", "", "Expand call details");
    const authorizedTools = element("ul", "authorized-tools");
    const tools = Array.isArray(call.authorized_tools) ? call.authorized_tools : [];
    if (tools.length) {
      tools.forEach((tool) => authorizedTools.append(element("li", "", tool)));
    } else {
      authorizedTools.append(element("li", "no-tools", "No authorized tools reported"));
    }
    details.append(detailSummary, authorizedTools);
    elements.callDetails.append(summary, stats, details);

    renderCallCounts(call.call_id);
    renderTimeline(call.call_id);
  }

  function showCallError(message, title) {
    state.selectedCallId = "";
    elements.callDetails.hidden = true;
    elements.callDetails.replaceChildren();
    elements.callState.replaceChildren();
    const empty = element("div", "empty-state");
    empty.append(
      element("span", "empty-state-icon", "×"),
      element("strong", "", title),
      element("p", "", message),
    );
    elements.callState.append(empty);
    elements.timeline.replaceChildren(
      element("li", "timeline-empty", "Select an available call to inspect audit activity."),
    );
  }

  async function loadCall(callId) {
    const trimmedId = callId.trim();
    if (!trimmedId) {
      showCallError("Enter a call ID to look up its current state.", "Call ID required");
      return;
    }

    state.selectedCallId = trimmedId;
    elements.callState.replaceChildren(
      element("div", "empty-state", "Loading call details…"),
    );
    elements.callDetails.hidden = true;
    try {
      const call = await fetchJson(`/calls/${encodeURIComponent(trimmedId)}`);
      if (typeof call.call_id !== "string" || !Array.isArray(call.authorized_tools)) {
        throw new Error("The call response is missing expected fields.");
      }
      renderCall(call);
    } catch (error) {
      const title = error.status === 404 ? "Call not found" : "Could not load call";
      showCallError(error.message, title);
    }
  }

  function exportAuditCsv() {
    const entries = filteredAuditEntries();
    if (!entries.length) {
      elements.resultCount.textContent = "No matching audit entries to export.";
      return;
    }
    const columns = [
      ["Time", (entry) => entry.timestamp],
      ["Event ID", (entry) => entry.event_id],
      ["Call ID", (entry) => entry.call_id],
      ["Event Type / Audit Entry Type", (entry) => entry.entry_type],
      ["Tool Name", () => ""],
      ["Decision", (entry) => entry.decision],
      ["Reason", (entry) => entry.reason],
      ["Sequence", (entry) => entry.sequence],
    ];
    const escapeCell = (value) => {
      const text = String(value ?? "");
      const safeText = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text;
      return `"${safeText.replace(/"/g, '""')}"`;
    };
    const csv = [
      columns.map(([label]) => escapeCell(label)).join(","),
      ...entries.map((entry) =>
        columns.map(([, getValue]) => escapeCell(getValue(entry))).join(","),
      ),
    ].join("\r\n");
    const blob = new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `voiceguard-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const gatewayCategoryLabels = {
    email: "Email",
    phone: "Phone",
    password: "Password",
    api_key: "API key",
    sensitive_data: "Sensitive data",
    security_code: "Security code",
    vulnerability: "Vulnerability",
    custom: "Custom phrase",
  };

  function showGatewayToast(message, isError) {
    elements.gatewayToast.textContent = message;
    elements.gatewayToast.classList.toggle("is-error", Boolean(isError));
    elements.gatewayToast.hidden = false;
    window.clearTimeout(showGatewayToast.timeout);
    showGatewayToast.timeout = window.setTimeout(() => {
      elements.gatewayToast.hidden = true;
    }, 4500);
  }

  function displayDate(date) {
    return date.toISOString().slice(0, 10);
  }

  function setInitialDateRanges() {
    const today = new Date();
    const start = new Date(today);
    start.setDate(start.getDate() - 29);
    const from = displayDate(start);
    const to = displayDate(today);
    elements.gatewayAuditStart.value = from;
    elements.gatewayAuditEnd.value = to;
    elements.analyticsStart.value = from;
    elements.analyticsEnd.value = to;
  }

  function updateGatewayMetrics(data) {
    const fields = [
      ["gateway-attacks-detected", data.attacks_detected],
      ["gateway-attacks-blocked", data.attacks_blocked],
      ["gateway-sensitive-detections", data.sensitive_detections],
      ["gateway-masked-information", data.masked_information],
      ["gateway-active-policies", data.active_policies],
      ["gateway-threat-metric", data.threat_score],
      ["gateway-threat-score", data.threat_score],
      ["zero-click-blocked", data.attacks_blocked],
    ];
    fields.forEach(([id, value]) => {
      document.getElementById(id).textContent =
        value === null || value === undefined ? "—" : String(value);
    });

    const level = document.querySelector("#gateway-threat-level");
    level.textContent = data.threat_level || "Unavailable";
    level.className = `threat-level threat-${String(data.threat_level || "").toLowerCase()}`;
    const gauge = document.querySelector("#gateway-threat-arc");
    const score = Math.max(0, Math.min(100, Number(data.threat_score) || 0));
    const arcLength = gauge.getTotalLength();
    gauge.style.strokeDasharray = String(arcLength);
    gauge.style.strokeDashoffset = String(arcLength * (1 - score / 100));
    document.querySelector(".gateway-gauge").dataset.threatLevel =
      String(data.threat_level || "low").toLowerCase();
    document.querySelector(".gateway-gauge").setAttribute(
      "aria-label",
      `Threat score ${score} out of 100, ${data.threat_level || "unavailable"}.`,
    );

    const patterns = Array.isArray(data.recent_patterns) ? data.recent_patterns : [];
    document.querySelector("#zero-click-patterns").textContent = patterns.length
      ? patterns
          .slice(0, 3)
          .map((pattern) => `${gatewayCategoryLabels[pattern.category] || pattern.category} (${pattern.count})`)
          .join(" · ")
      : "No recent patterns";
    document.querySelector("#gateway-updated").textContent =
      `Updated ${formatTimestamp(new Date().toISOString())} · 24h threat window`;
  }

  async function loadGatewayOverview() {
    try {
      const data = await fetchJson("/gateway/overview");
      updateGatewayMetrics(data);
    } catch (error) {
      document.querySelector("#gateway-updated").textContent =
        `Overview unavailable: ${error.message}`;
      throw error;
    }
  }

  function auditQuery(offset, limit) {
    const params = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    });
    const filters = [
      ["severity", elements.gatewaySeverityFilter.value],
      ["action", elements.gatewayActionFilter.value],
      ["direction", elements.gatewayDirectionFilter.value],
      ["start_date", elements.gatewayAuditStart.value],
      ["end_date", elements.gatewayAuditEnd.value],
      ["search", elements.gatewayAuditSearch.value.trim()],
    ];
    filters.forEach(([key, value]) => {
      if (value) params.set(key, value);
    });
    return params;
  }

  function makeBadge(text, kind) {
    const badge = element("span", `gateway-badge ${kind || ""}`, text);
    return badge;
  }

  function renderGatewayRows(tbody, entries, emptyMessage) {
    tbody.replaceChildren();
    if (!entries.length) {
      const row = element("tr");
      const cell = element("td", "table-message", emptyMessage);
      cell.colSpan = tbody.id === "monitor-rows" ? 5 : 7;
      row.append(cell);
      tbody.append(row);
      return;
    }

    const fragment = document.createDocumentFragment();
    entries.forEach((entry) => {
      const row = element("tr", entry.dry_run ? "is-simulated" : "");
      const time = document.createElement("time");
      time.dateTime = entry.timestamp;
      time.textContent = formatTimestamp(entry.timestamp);
      const timeCell = document.createElement("td");
      timeCell.append(time);

      const direction = element("td", "", entry.direction);
      const policies = entry.matched_policy_names.length
        ? entry.matched_policy_names.join(", ")
        : "No policy match";
      const policyCell = element("td", "policy-cell", policies);
      const severityCell = document.createElement("td");
      severityCell.append(
        makeBadge(entry.severity, `severity-${entry.severity.toLowerCase()}`),
      );

      if (tbody.id === "monitor-rows") {
        const statusCell = document.createElement("td");
        const actionText = entry.dry_run
          ? `DRY RUN · WOULD ${entry.would_action}`
          : `${entry.action_taken} · ${entry.request_status}`;
        statusCell.append(
          makeBadge(
            actionText,
            entry.dry_run
              ? "action-simulated"
              : `action-${entry.would_action.toLowerCase()}`,
          ),
        );
        row.append(timeCell, direction, policyCell, severityCell, statusCell);
      } else {
        const contentCell = element(
          "td",
          "detected-content-cell",
          entry.detected_content,
        );
        contentCell.title = "Audit stores category summaries only, never matched values.";
        const actionCell = document.createElement("td");
        const actionText = entry.dry_run
          ? `DRY RUN · WOULD ${entry.would_action}`
          : `${entry.action_taken} · ${entry.request_status}`;
        actionCell.append(
          makeBadge(
            actionText,
            entry.dry_run
              ? "action-simulated"
              : `action-${entry.would_action.toLowerCase()}`,
          ),
        );
        const ipCell = element("td", "mono", entry.client_ip || "—");
        row.append(timeCell, direction, policyCell, severityCell, contentCell, actionCell, ipCell);
      }
      fragment.append(row);
    });
    tbody.append(fragment);
  }

  async function loadGatewayAudit() {
    if (state.gatewayAuditLoading) return;
    state.gatewayAuditLoading = true;
    const params = auditQuery(state.gatewayAuditOffset, state.gatewayAuditLimit);
    elements.gatewayAuditRows.replaceChildren();
    const loadingRow = element("tr");
    const loadingCell = element("td", "table-message", "Loading persisted gateway events…");
    loadingCell.colSpan = 7;
    loadingRow.append(loadingCell);
    elements.gatewayAuditRows.append(loadingRow);
    try {
      const result = await fetchJson(`/gateway/audit?${params}`);
      state.gatewayAuditEntries = result.items;
      state.gatewayAuditTotal = result.total;
      state.gatewayAuditLimit = result.limit;
      state.gatewayAuditOffset = result.offset;
      renderGatewayRows(
        elements.gatewayAuditRows,
        result.items,
        result.total ? "No events match these filters." : "No gateway events recorded yet.",
      );
      elements.gatewayAuditCount.textContent =
        `${result.total} total · ${result.items.length} on this page`;
      const first = result.total ? result.offset + 1 : 0;
      const last = Math.min(result.offset + result.items.length, result.total);
      elements.gatewayAuditPage.textContent =
        `Showing ${first}–${last} of ${result.total}. Matched values are never stored.`;
      elements.gatewayAuditPrevious.disabled = result.offset === 0;
      elements.gatewayAuditNext.disabled = result.offset + result.items.length >= result.total;
    } catch (error) {
      state.gatewayAuditEntries = [];
      elements.gatewayAuditRows.replaceChildren();
      const row = element("tr");
      const cell = element("td", "table-message", `Gateway audit unavailable: ${error.message}`);
      cell.colSpan = 7;
      row.append(cell);
      elements.gatewayAuditRows.append(row);
      elements.gatewayAuditCount.textContent = "Audit unavailable";
      elements.gatewayAuditPage.textContent = "Use Refresh to retry.";
      elements.gatewayAuditPrevious.disabled = true;
      elements.gatewayAuditNext.disabled = true;
    } finally {
      state.gatewayAuditLoading = false;
    }
  }

  async function loadMonitorFeed() {
    try {
      const result = await fetchJson("/gateway/audit?limit=30&offset=0");
      state.monitorEntries = result.items;
      renderGatewayRows(
        elements.monitorRows,
        result.items.slice(0, 12),
        "No inspected requests yet. Submit a safe test string to create an event.",
      );
      const entries = result.items;
      document.querySelector("#monitor-feed-count").textContent =
        `Latest ${entries.length} of ${result.total}`;
      document.querySelector("#monitor-incoming").textContent = String(
        entries.filter((entry) => entry.direction === "INCOMING").length,
      );
      document.querySelector("#monitor-outgoing").textContent = String(
        entries.filter((entry) => entry.direction === "OUTGOING").length,
      );
      document.querySelector("#monitor-threats").textContent = String(
        entries.filter((entry) => entry.is_attack).length,
      );
      document.querySelector("#monitor-blocked").textContent = String(
        entries.filter((entry) => entry.action_taken === "BLOCK").length,
      );
      document.querySelector("#monitor-masked").textContent = String(
        entries.filter((entry) => entry.action_taken === "MASK").length,
      );
    } catch (error) {
      elements.monitorRows.replaceChildren();
      const row = element("tr");
      const cell = element("td", "table-message", `Monitoring feed unavailable: ${error.message}`);
      cell.colSpan = 5;
      row.append(cell);
      elements.monitorRows.append(row);
      document.querySelector("#monitor-feed-count").textContent = "Feed unavailable";
    }
  }

  function updateMonitorControls() {
    const status = document.querySelector("#monitoring-status");
    const zeroClickStatus = document.querySelector("#zero-click-status");
    status.className = `monitoring-state ${state.monitorActive ? "is-running" : "is-stopped"}`;
    status.replaceChildren(
      element("span"),
      document.createTextNode(state.monitorActive ? " MONITORING" : " STOPPED"),
    );
    zeroClickStatus.className = `monitoring-state ${state.monitorActive ? "is-running" : "is-stopped"}`;
    zeroClickStatus.replaceChildren(
      element("span"),
      document.createTextNode(state.monitorActive ? " ACTIVE" : " INACTIVE"),
    );
    document.querySelector("#start-monitoring").disabled = state.monitorActive;
    document.querySelector("#stop-monitoring").disabled = !state.monitorActive;
  }

  function startGatewayMonitoring() {
    if (state.monitorActive) return;
    state.monitorActive = true;
    updateMonitorControls();
    loadMonitorFeed();
    loadGatewayOverview();
    state.monitorInterval = window.setInterval(() => {
      if (!document.hidden) {
        loadMonitorFeed();
        loadGatewayOverview();
        if (state.gatewayAuditOffset === 0) loadGatewayAudit();
      }
    }, 2500);
  }

  function stopGatewayMonitoring() {
    state.monitorActive = false;
    window.clearInterval(state.monitorInterval);
    state.monitorInterval = null;
    updateMonitorControls();
  }

  function renderInspectionResult(result) {
    const container = elements.inspectionResult;
    container.replaceChildren();
    const heading = element(
      "strong",
      `inspection-heading ${result.action_taken === "BLOCK" ? "is-blocked" : ""}`,
      result.dry_run
        ? `DRY RUN · WOULD ${result.would_action}`
        : `${result.request_status} · ${result.would_action}`,
    );
    const details = element(
      "p",
      "",
      result.matched_policies.length
        ? result.matched_policies
            .map(
              (match) =>
                `${match.policy_name} · ${match.severity} · ${match.match_count} match${match.match_count === 1 ? "" : "es"}`,
            )
            .join(" | ")
        : "No enabled policy matched this content.",
    );
    const summary = element("p", "redacted-summary", result.detected_content);
    const metadata = element(
      "small",
      "inspection-meta",
      `${result.direction} · ${result.event_id} · ${formatTimestamp(result.timestamp)}`,
    );
    container.append(heading, details, summary, metadata);
    if (result.redacted_preview) {
      const preview = element("pre", "redacted-preview", result.redacted_preview);
      container.append(preview);
    }
  }

  async function inspectGatewayContent(event) {
    event.preventDefault();
    const content = elements.inspectContent.value;
    if (!content.trim()) {
      showGatewayToast("Enter content to inspect.", true);
      return;
    }
    elements.inspectSubmit.disabled = true;
    elements.inspectSubmit.textContent = "Inspecting…";
    try {
      const result = await fetchJson("/gateway/inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          direction: document.querySelector("#gateway-direction").value,
          content,
          dry_run: state.dryRunEnabled,
        }),
      });
      renderInspectionResult(result);
      elements.inspectContent.value = "";
      await Promise.all([
        loadGatewayOverview(),
        loadGatewayAudit(),
        loadMonitorFeed(),
        loadAnalytics(),
      ]);
      showGatewayToast(
        result.dry_run
          ? `Dry run recorded; would ${result.would_action.toLowerCase()} this content.`
          : `Inspection recorded: ${result.request_status.toLowerCase()}.`,
        false,
      );
    } catch (error) {
      showGatewayToast(`Inspection failed: ${error.message}`, true);
    } finally {
      elements.inspectSubmit.disabled = false;
      elements.inspectSubmit.textContent = "Inspect Content";
    }
  }

  function setDryRun(enabled) {
    state.dryRunEnabled = enabled;
    const button = document.querySelector("#dry-run-toggle");
    button.setAttribute("aria-pressed", String(enabled));
    button.textContent = enabled ? "Disable Dry Run" : "Enable Dry Run";
    button.classList.toggle("is-dry-run", enabled);
    document.querySelector("#dry-run-description").textContent = enabled
      ? "Detections are logged as simulated; no action is applied."
      : "Configured actions are enforced in the local simulator.";
    document.querySelector("#inspect-mode-label").textContent = enabled
      ? "Dry Run · no action applied"
      : "Enforcement mode · simulator only";
  }

  function policyCard(policy) {
    const card = element("article", `policy-card ${policy.enabled ? "" : "is-disabled"}`);
    const top = element("div", "policy-card-top");
    const identity = element("div");
    identity.append(
      element("h3", "", policy.name),
      element("p", "policy-description", policy.description || "No description provided."),
    );
    const status = makeBadge(policy.enabled ? "ENABLED" : "DISABLED", policy.enabled ? "policy-on" : "policy-off");
    top.append(identity, status);

    const badges = element("div", "policy-badges");
    badges.append(
      makeBadge(gatewayCategoryLabels[policy.category] || policy.category, "policy-category"),
      makeBadge(policy.severity, `severity-${policy.severity.toLowerCase()}`),
      makeBadge(policy.action, `action-${policy.action.toLowerCase()}`),
    );
    if (policy.category === "custom" && policy.rule_value) {
      badges.append(makeBadge(`Literal: ${policy.rule_value}`, "policy-literal"));
    }

    const controls = element("div", "policy-controls");
    const enabledLabel = element("label", "policy-toggle");
    const toggle = document.createElement("input");
    toggle.type = "checkbox";
    toggle.checked = policy.enabled;
    toggle.setAttribute("aria-label", `${policy.enabled ? "Disable" : "Enable"} ${policy.name}`);
    toggle.addEventListener("change", () => updatePolicy(policy.id, { enabled: toggle.checked }));
    enabledLabel.append(toggle, element("span", "", "Enabled"));
    const edit = element("button", "button button-quiet", "Edit");
    edit.type = "button";
    edit.addEventListener("click", () => openPolicyDialog(policy));
    const remove = element("button", "button button-quiet button-delete-link", "Delete");
    remove.type = "button";
    remove.addEventListener("click", () => openDeletePolicyDialog(policy));
    controls.append(enabledLabel, edit, remove);
    card.append(top, badges, controls);
    return card;
  }

  function renderPolicies() {
    elements.policyList.replaceChildren();
    if (!state.gatewayPolicies.length) {
      elements.policyList.append(
        element(
          "div",
          "policy-empty",
          "No policies configured. Add a policy to enable gateway detection.",
        ),
      );
      return;
    }
    state.gatewayPolicies.forEach((policy) => {
      elements.policyList.append(policyCard(policy));
    });
  }

  async function loadGatewayPolicies() {
    try {
      const response = await fetchJson("/gateway/policies");
      if (!Array.isArray(response.items)) {
        throw new Error("The policy response is missing its items list.");
      }
      state.gatewayPolicies = response.items;
      renderPolicies();
    } catch (error) {
      elements.policyList.replaceChildren(
        element("div", "policy-empty is-error", `Policies unavailable: ${error.message}`),
      );
      throw error;
    }
  }

  function openPolicyDialog(policy) {
    elements.policyForm.reset();
    document.querySelector("#policy-form-error").textContent = "";
    document.querySelector("#policy-id").value = policy ? policy.id : "";
    document.querySelector("#policy-name").value = policy ? policy.name : "";
    document.querySelector("#policy-category").value = policy ? policy.category : "email";
    document.querySelector("#policy-severity").value = policy ? policy.severity : "WARNING";
    document.querySelector("#policy-action").value = policy ? policy.action : "MASK";
    document.querySelector("#policy-enabled").checked = policy ? policy.enabled : true;
    document.querySelector("#policy-rule-value").value = policy?.rule_value || "";
    document.querySelector("#policy-description").value = policy ? policy.description : "";
    document.querySelector("#policy-dialog-title").textContent = policy
      ? "Edit security policy"
      : "Add security policy";
    document.querySelector("#policy-save").textContent = policy ? "Save Changes" : "Save Policy";
    updateCustomRuleFields();
    elements.policyDialog.showModal();
  }

  function updateCustomRuleFields() {
    const isCustom = document.querySelector("#policy-category").value === "custom";
    document.querySelector("#policy-rule-label").hidden = !isCustom;
    document.querySelector("#policy-rule-value").hidden = !isCustom;
    document.querySelector("#policy-rule-help").hidden = !isCustom;
    document.querySelector("#policy-rule-value").required = isCustom;
  }

  async function updatePolicy(policyId, changes) {
    try {
      const updated = await fetchJson(`/gateway/policies/${encodeURIComponent(policyId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(changes),
      });
      state.gatewayPolicies = state.gatewayPolicies.map((policy) =>
        policy.id === policyId ? updated : policy,
      );
      renderPolicies();
      await Promise.all([loadGatewayOverview(), loadAnalytics()]);
      showGatewayToast(`Policy "${updated.name}" updated.`, false);
    } catch (error) {
      showGatewayToast(`Policy update failed: ${error.message}`, true);
      loadGatewayPolicies();
    }
  }

  async function savePolicy(event) {
    event.preventDefault();
    const policyId = document.querySelector("#policy-id").value;
    const category = document.querySelector("#policy-category").value;
    const policy = {
      name: document.querySelector("#policy-name").value.trim(),
      category,
      severity: document.querySelector("#policy-severity").value,
      action: document.querySelector("#policy-action").value,
      enabled: document.querySelector("#policy-enabled").checked,
      rule_value:
        category === "custom"
          ? document.querySelector("#policy-rule-value").value.trim()
          : null,
      description: document.querySelector("#policy-description").value.trim(),
    };
    const saveButton = document.querySelector("#policy-save");
    saveButton.disabled = true;
    saveButton.textContent = "Saving…";
    try {
      const result = await fetchJson(
        policyId
          ? `/gateway/policies/${encodeURIComponent(policyId)}`
          : "/gateway/policies",
        {
          method: policyId ? "PATCH" : "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(policyId ? policy : policy),
        },
      );
      elements.policyDialog.close();
      await Promise.all([
        loadGatewayPolicies(),
        loadGatewayOverview(),
        loadGatewayAudit(),
        loadAnalytics(),
      ]);
      showGatewayToast(`Policy "${result.name}" saved.`, false);
    } catch (error) {
      document.querySelector("#policy-form-error").textContent = error.message;
    } finally {
      saveButton.disabled = false;
      saveButton.textContent = policyId ? "Save Changes" : "Save Policy";
    }
  }

  function openDeletePolicyDialog(policy) {
    state.deletingPolicyId = policy.id;
    document.querySelector("#delete-policy-title").textContent = `Delete "${policy.name}"?`;
    document.querySelector("#delete-policy-message").textContent =
      "This removes the policy from future inspections. Existing audit events are retained.";
    elements.deletePolicyDialog.showModal();
  }

  async function deletePolicy() {
    const policyId = state.deletingPolicyId;
    if (!policyId) return;
    const button = document.querySelector("#delete-policy-confirm");
    button.disabled = true;
    try {
      await fetchJson(`/gateway/policies/${encodeURIComponent(policyId)}`, {
        method: "DELETE",
      });
      elements.deletePolicyDialog.close();
      state.deletingPolicyId = "";
      await Promise.all([
        loadGatewayPolicies(),
        loadGatewayOverview(),
        loadGatewayAudit(),
        loadAnalytics(),
      ]);
      showGatewayToast("Policy deleted. Historical audit data was kept.", false);
    } catch (error) {
      showGatewayToast(`Could not delete policy: ${error.message}`, true);
    } finally {
      button.disabled = false;
    }
  }

  function groupedAnalytics(rows, grouping) {
    if (grouping === "daily") return rows;
    const weeks = new Map();
    rows.forEach((row) => {
      const date = new Date(`${row.date}T00:00:00Z`);
      const dayFromMonday = (date.getUTCDay() + 6) % 7;
      date.setUTCDate(date.getUTCDate() - dayFromMonday);
      const key = date.toISOString().slice(0, 10);
      if (!weeks.has(key)) {
        weeks.set(key, {
          date: key,
          attacks: 0,
          sensitive_detections: 0,
          blocked: 0,
          allowed: 0,
          detections: 0,
          total: 0,
        });
      }
      const bucket = weeks.get(key);
      ["attacks", "sensitive_detections", "blocked", "allowed", "detections", "total"]
        .forEach((field) => {
          bucket[field] += row[field] || 0;
        });
    });
    return [...weeks.values()];
  }

  function renderBarChart(container, rows, series) {
    container.replaceChildren();
    if (!rows.length) {
      container.append(element("p", "chart-empty", "No events for this date range."));
      return;
    }
    const legend = element("div", "chart-legend");
    series.forEach((item) => {
      const label = element("span", "legend-item");
      const marker = element("i", "legend-marker");
      marker.style.backgroundColor = item.color;
      label.append(marker, document.createTextNode(item.label));
      legend.append(label);
    });
    const chart = element("div", "bar-chart");
    const maximum = Math.max(1, ...rows.flatMap((row) => series.map((item) => row[item.key] || 0)));
    rows.forEach((row) => {
      const column = element("div", "bar-column");
      const group = element("div", "bar-group");
      group.setAttribute(
        "aria-label",
        `${row.date}: ${series.map((item) => `${item.label} ${row[item.key] || 0}`).join(", ")}`,
      );
      series.forEach((item) => {
        const bar = element("span", "chart-bar");
        bar.style.height = `${Math.max(2, ((row[item.key] || 0) / maximum) * 100)}%`;
        bar.style.backgroundColor = item.color;
        bar.title = `${item.label}: ${row[item.key] || 0}`;
        group.append(bar);
      });
      const date = new Date(`${row.date}T00:00:00Z`);
      const label = element(
        "small",
        "bar-date",
        `${date.getUTCMonth() + 1}/${date.getUTCDate()}`,
      );
      column.append(group, label);
      chart.append(column);
    });
    container.append(legend, chart);
  }

  function renderDistributionChart(container, entries, colorClass) {
    container.replaceChildren();
    const available = entries.filter((item) => item.count > 0);
    if (!available.length) {
      container.append(element("p", "chart-empty", "No detections for this date range."));
      return;
    }
    const maxCount = Math.max(...available.map((item) => item.count));
    available.forEach((item) => {
      const row = element("div", "distribution-row");
      const label = element("div", "distribution-label");
      label.append(
        element("span", "", item.label),
        element("strong", "", String(item.count)),
      );
      const track = element("div", "distribution-track");
      const fill = element("span", `distribution-fill ${colorClass}`);
      fill.style.width = `${Math.max(3, (item.count / maxCount) * 100)}%`;
      track.append(fill);
      row.append(label, track);
      container.append(row);
    });
  }

  async function loadAnalytics() {
    const params = new URLSearchParams();
    if (elements.analyticsStart.value) params.set("start_date", elements.analyticsStart.value);
    if (elements.analyticsEnd.value) params.set("end_date", elements.analyticsEnd.value);
    try {
      const result = await fetchJson(`/gateway/analytics?${params}`);
      const rows = groupedAnalytics(result.daily, elements.analyticsGrouping.value);
      renderBarChart(document.querySelector("#attacks-chart"), rows, [
        { key: "attacks", label: "Attacks", color: "#f06363" },
        { key: "sensitive_detections", label: "Sensitive detections", color: "#a884ef" },
      ]);
      renderBarChart(document.querySelector("#traffic-chart"), rows, [
        { key: "blocked", label: "Blocked", color: "#f06363" },
        { key: "allowed", label: "Allowed", color: "#39c98a" },
      ]);
      renderDistributionChart(
        document.querySelector("#severity-chart"),
        ["CRITICAL", "WARNING", "INFO"].map((severity) => ({
          label: severity,
          count: result.severity_distribution[severity] || 0,
        })),
        "distribution-severity",
      );
      renderDistributionChart(
        document.querySelector("#policy-chart"),
        result.top_policies.map((policy) => ({
          label: `${policy.name} · ${gatewayCategoryLabels[policy.category] || policy.category}`,
          count: policy.count,
        })),
        "distribution-policy",
      );
      const totalDetections = result.daily.reduce((sum, item) => sum + item.detections, 0);
      const totalAttacks = result.daily.reduce((sum, item) => sum + item.attacks, 0);
      document.querySelector("#analytics-summary").textContent =
        `${result.start_date} to ${result.end_date} · ${totalAttacks} attacks · ${totalDetections} total detections · actual events only`;
    } catch (error) {
      ["#attacks-chart", "#traffic-chart", "#severity-chart", "#policy-chart"]
        .forEach((selector) => {
          document.querySelector(selector).replaceChildren(
            element("p", "chart-empty is-error", `Analytics unavailable: ${error.message}`),
          );
        });
      document.querySelector("#analytics-summary").textContent =
        "Analytics are unavailable. Check the backend connection and retry.";
    }
  }

  async function refreshGatewayDashboard() {
    await Promise.allSettled([
      loadGatewayOverview(),
      loadGatewayPolicies(),
      loadGatewayAudit(),
      loadMonitorFeed(),
      loadAnalytics(),
    ]);
  }

  function bindNavigation() {
    const links = [...document.querySelectorAll(".nav-link")];
    function activateCurrentLink() {
      const hash = window.location.hash || "#gateway-overview";
      links.forEach((link) => {
        const active = link.getAttribute("href") === hash;
        link.classList.toggle("is-active", active);
        if (active) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      });
    }
    links.forEach((link) => link.addEventListener("click", () => {
      window.setTimeout(activateCurrentLink, 0);
    }));
    window.addEventListener("hashchange", activateCurrentLink);
    activateCurrentLink();
  }

  elements.refreshAudit.addEventListener("click", () => {
    state.auditOffset = 0;
    loadAudit();
  });
  elements.refreshAll.addEventListener("click", async () => {
    elements.refreshAll.disabled = true;
    state.auditOffset = 0;
    state.gatewayAuditOffset = 0;
    await Promise.all([
      loadHealth(),
      loadAudit(),
      refreshGatewayDashboard(),
    ]);
    elements.refreshAll.disabled = false;
  });
  elements.auditSearch.addEventListener("input", renderAudit);
  elements.eventTypeFilter.addEventListener("change", renderAudit);
  elements.decisionFilter.addEventListener("change", () => {
    state.auditOffset = 0;
    loadAudit();
  });
  elements.auditPrevious.addEventListener("click", () => {
    if (state.auditOffset === 0) return;
    state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
    loadAudit();
  });
  elements.auditNext.addEventListener("click", () => {
    if (state.auditEntries.length < state.auditLimit) return;
    state.auditOffset += state.auditLimit;
    loadAudit();
  });
  elements.exportAudit.addEventListener("click", exportAuditCsv);
  elements.callForm.addEventListener("submit", (event) => {
    event.preventDefault();
    loadCall(elements.callIdInput.value);
  });
  elements.auditRows.addEventListener("click", (event) => {
    const button = event.target.closest("[data-call-id]");
    if (!button) return;
    elements.callIdInput.value = button.dataset.callId;
    loadCall(button.dataset.callId);
    document.querySelector("#calls").scrollIntoView({ behavior: "smooth" });
  });

  document.querySelector("#gateway-refresh-audit").addEventListener("click", () => {
    state.gatewayAuditOffset = 0;
    loadGatewayAudit();
  });
  document.querySelector("#gateway-audit-previous").addEventListener("click", () => {
    if (state.gatewayAuditOffset === 0) return;
    state.gatewayAuditOffset = Math.max(
      0,
      state.gatewayAuditOffset - state.gatewayAuditLimit,
    );
    loadGatewayAudit();
  });
  document.querySelector("#gateway-audit-next").addEventListener("click", () => {
    if (state.gatewayAuditOffset + state.gatewayAuditLimit >= state.gatewayAuditTotal) return;
    state.gatewayAuditOffset += state.gatewayAuditLimit;
    loadGatewayAudit();
  });
  [
    elements.gatewayAuditStart,
    elements.gatewayAuditEnd,
    elements.gatewaySeverityFilter,
    elements.gatewayActionFilter,
    elements.gatewayDirectionFilter,
  ].forEach((input) => {
    input.addEventListener("change", () => {
      state.gatewayAuditOffset = 0;
      loadGatewayAudit();
    });
  });
  elements.gatewayAuditSearch.addEventListener("input", () => {
    window.clearTimeout(state.auditDebounce);
    state.auditDebounce = window.setTimeout(() => {
      state.gatewayAuditOffset = 0;
      loadGatewayAudit();
    }, 250);
  });
  document.querySelector("#gateway-export-audit").addEventListener("click", () => {
    if (!state.gatewayAuditEntries.length) {
      showGatewayToast("There are no current-page gateway events to export.", true);
      return;
    }
    const headings = [
      "Time",
      "Direction",
      "Policy",
      "Severity",
      "Detected Content (Redacted)",
      "Action",
      "Request Status",
      "Client IP",
      "Dry Run",
    ];
    const quoteCsv = (value) => {
      const text = String(value ?? "");
      const safe = /^[\s]*[=+\-@]/.test(text) ? `'${text}` : text;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const rows = state.gatewayAuditEntries.map((entry) => [
      entry.timestamp,
      entry.direction,
      entry.matched_policy_names.join("; "),
      entry.severity,
      entry.detected_content,
      entry.dry_run ? `SIMULATED (would ${entry.would_action})` : entry.action_taken,
      entry.request_status,
      entry.client_ip,
      entry.dry_run ? "yes" : "no",
    ]);
    const csv = [
      headings.map(quoteCsv).join(","),
      ...rows.map((row) => row.map(quoteCsv).join(",")),
    ].join("\r\n");
    const url = URL.createObjectURL(
      new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = `voiceguard-gateway-audit-${displayDate(new Date())}.csv`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.querySelector("#dry-run-toggle").addEventListener("click", () => {
    setDryRun(!state.dryRunEnabled);
  });
  document.querySelector("#start-monitoring").addEventListener("click", startGatewayMonitoring);
  document.querySelector("#stop-monitoring").addEventListener("click", stopGatewayMonitoring);
  elements.inspectForm.addEventListener("submit", inspectGatewayContent);

  document.querySelector("#add-policy").addEventListener("click", () => openPolicyDialog(null));
  elements.policyForm.addEventListener("submit", savePolicy);
  document.querySelector("#policy-category").addEventListener("change", updateCustomRuleFields);
  document.querySelector("#policy-dialog-close").addEventListener("click", () => elements.policyDialog.close());
  document.querySelector("#policy-cancel").addEventListener("click", () => elements.policyDialog.close());
  document.querySelector("#delete-policy-cancel").addEventListener("click", () => {
    elements.deletePolicyDialog.close();
    state.deletingPolicyId = "";
  });
  document.querySelector("#delete-policy-confirm").addEventListener("click", deletePolicy);
  elements.analyticsStart.addEventListener("change", loadAnalytics);
  elements.analyticsEnd.addEventListener("change", loadAnalytics);
  document.querySelector("#analytics-refresh").addEventListener("click", loadAnalytics);
  elements.analyticsGrouping.addEventListener("change", loadAnalytics);

  bindNavigation();
  updateClock();
  setInitialDateRanges();
  setDryRun(false);
  updateMonitorControls();
  window.setInterval(updateClock, 1000);
  window.setInterval(() => {
    if (!document.hidden) {
      loadHealth();
      if (state.auditOffset === 0) loadAudit();
      loadGatewayOverview();
      loadGatewayPolicies();
      if (state.gatewayAuditOffset === 0) loadGatewayAudit();
      loadAnalytics();
      if (!state.monitorActive) loadMonitorFeed();
    }
  }, 15000);
  loadHealth();
  loadAudit();
  refreshGatewayDashboard();
})();
