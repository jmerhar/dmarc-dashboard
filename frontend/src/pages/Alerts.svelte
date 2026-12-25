<!--
  @component
  The alerts: the active ones (open or acknowledged) by default, the resolved ones, or all.
  Alerts open and resolve themselves; acknowledging one stops it being notified again while it
  lasts. Refreshes itself every minute while visible.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import StatusBadge from "../components/StatusBadge.svelte";
  import type { Alert, AlertFilter, Api } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { moment } from "../lib/format";
  import { alertKind, alertState } from "../lib/labels";
  import { latest } from "../lib/latest";
  import { live } from "../lib/live";
  import { routeHref } from "../lib/routes";

  let { api, onChanged }: { api: Api; /** Called after an alert is acknowledged or opened again. */ onChanged?: () => void } =
    $props();

  const TABS: { show: AlertFilter; label: string }[] = [
    { show: "active", label: "Active" },
    { show: "resolved", label: "Resolved" },
    { show: "all", label: "All" },
  ];

  let show = $state<AlertFilter>("active");
  let alerts = $state<Alert[] | null>(null);
  let loading = $state(false);
  let error = $state("");
  let actionError = $state("");
  let busy = $state<number | null>(null);

  const requests = latest();

  async function load(): Promise<void> {
    const current = requests.next();
    loading = true;
    try {
      const answer = await api.alerts(show);
      if (!current()) return;
      alerts = answer;
      error = "";
    } catch (failure) {
      if (current()) error = errorMessage(failure);
    } finally {
      if (current()) loading = false;
    }
  }

  onMount(() => live(load));

  function pick(tab: AlertFilter): void {
    show = tab;
    void load();
  }

  async function act(alert: Alert, acknowledge: boolean): Promise<void> {
    busy = alert.id;
    actionError = "";
    try {
      const changed = await (acknowledge ? api.acknowledge(alert.id) : api.unacknowledge(alert.id));
      // A refresh still under way was asked before the acknowledgement, so its list must not replace it.
      requests.next();
      loading = false;
      alerts = alerts!.map((one) => (one.id === changed.id ? changed : one));
      onChanged?.();
    } catch (failure) {
      actionError = errorMessage(failure);
    } finally {
      busy = null;
    }
  }
</script>

<h1 tabindex="-1">Alerts</h1>
<div class="segmented tabs-row" role="group" aria-label="Which alerts">
  {#each TABS as tab (tab.show)}
    <button type="button" class="secondary" aria-pressed={show === tab.show} onclick={() => pick(tab.show)}>{tab.label}</button>
  {/each}
</div>
{#if error}<p role="alert">{error}</p>{/if}
{#if actionError}<p role="alert">{actionError}</p>{/if}

{#if alerts}
  <div class:refreshing={loading}>
    {#if alerts.length === 0}
      <p class="muted">{show === "resolved" ? "No resolved alerts." : show === "all" ? "No alerts yet." : "No active alerts: all is well."}</p>
    {:else}
      <ul class="alert-list">
        {#each alerts as alert (alert.id)}
          <li class="card">
            <div class="badges">
              <StatusBadge status={alertKind(alert.kind)} prefix="Kind:" />
              <StatusBadge status={alertState(alert.status)} prefix="Status:" />
              {#if alert.domain}<a href={routeHref({ page: "domain", name: alert.domain })}>{alert.domain}</a>{/if}
            </div>
            <h2>{alert.title}</h2>
            <p class="muted small">
              First seen {moment(alert.first_seen)} · last seen {moment(alert.last_seen)}
              {#if alert.resolved_at}· resolved {moment(alert.resolved_at)}{/if}
            </p>
            {#if alert.status === "open"}
              <div class="actions">
                <button type="button" class="secondary" disabled={busy === alert.id} onclick={() => act(alert, true)}>Acknowledge</button>
              </div>
            {:else if alert.status === "acknowledged"}
              <div class="actions">
                <button type="button" class="secondary" disabled={busy === alert.id} onclick={() => act(alert, false)}>Unacknowledge</button>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
  </div>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}
