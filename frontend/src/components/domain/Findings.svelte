<!--
  @component
  What needs attention on a domain: its open and acknowledged alerts, then the findings the
  period's reports raise, worst first.
-->
<script lang="ts">
  import type { Alert, Flag } from "../../lib/api";
  import { moment } from "../../lib/format";
  import { alertKind, alertState, severity, severityRank } from "../../lib/labels";
  import { routeHref } from "../../lib/routes";
  import Section from "../Section.svelte";
  import StatusBadge from "../StatusBadge.svelte";

  let { flags, alerts }: { flags: readonly Flag[]; alerts: readonly Alert[] } = $props();

  const sorted = $derived([...flags].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)));
</script>

<Section title="Findings" count={flags.length + alerts.length}>
  {#if flags.length === 0 && alerts.length === 0}
    <p class="muted">Nothing to look at: no open alerts, and the reports raise no findings.</p>
  {/if}
  {#if alerts.length > 0}
    <h3>Alerts</h3>
    <ul class="items">
      {#each alerts as alert (alert.id)}
        <li>
          <StatusBadge status={alertKind(alert.kind)} prefix="Kind:" />
          <a href={routeHref({ page: "alerts" })}>{alert.title}</a>
          <small>since {moment(alert.first_seen)} · {alertState(alert.status).label}</small>
        </li>
      {/each}
    </ul>
  {/if}
  {#if sorted.length > 0}
    <h3>From the reports</h3>
    <ul class="items">
      {#each sorted as flag, index (index)}
        <li><StatusBadge status={severity(flag.severity)} prefix="Severity:" /> {flag.message}</li>
      {/each}
    </ul>
  {/if}
</Section>
