<!--
  @component
  The home page: every domain at a glance over the chosen period, with the headline figures above
  and anything wrong with the mailbox above those. Refreshes itself every minute while visible.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import DailyChart from "../components/DailyChart.svelte";
  import MailboxBanner from "../components/MailboxBanner.svelte";
  import PeriodPicker from "../components/PeriodPicker.svelte";
  import StatusBadge from "../components/StatusBadge.svelte";
  import WorkButton from "../components/WorkButton.svelte";
  import type { Api, Mailbox, OverviewData } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, counted, day, rate, reportDayOf } from "../lib/format";
  import { alertKind, policyStatus, readinessStatus } from "../lib/labels";
  import { latest } from "../lib/latest";
  import { live } from "../lib/live";
  import { chosenPeriod } from "../lib/period";
  import { routeHref } from "../lib/routes";

  let { api }: { api: Api } = $props();

  let days = $state(chosenPeriod());
  let data = $state<OverviewData | null>(null);
  /** The period `data` covers, which trails `days` until the newly chosen period's data arrives. */
  let shownDays = $state(0);
  let mailbox = $state<Mailbox | null>(null);
  let loading = $state(false);
  let error = $state("");
  const requests = latest();

  async function load(): Promise<void> {
    const current = requests.next();
    loading = true;
    const asked = days;
    try {
      const [overview, settings] = await Promise.all([api.overview(asked), api.settings()]);
      if (!current()) return;
      data = overview;
      shownDays = asked;
      mailbox = settings.mailbox;
      error = "";
    } catch (failure) {
      if (current()) error = errorMessage(failure);
    } finally {
      if (current()) loading = false;
    }
  }

  onMount(() => live(load));

  let following = $state<string | null>(null);
  let followError = $state("");

  /** Follow an ignored domain again, and reload so its card comes back. */
  async function follow(name: string): Promise<void> {
    following = name;
    followError = "";
    try {
      await api.ignoreDomain(name, false);
      await load();
    } catch (failure) {
      followError = errorMessage(failure);
    } finally {
      following = null;
    }
  }

  const openAlerts = $derived(data ? data.alerts.actionable + data.alerts.suspicious + data.alerts.operational : 0);
  const alertsHref = routeHref({ page: "alerts" });
</script>

<h1 tabindex="-1">Overview</h1>
{#if mailbox}<MailboxBanner {mailbox} />{/if}
<PeriodPicker bind:days onchange={() => void load()} />
{#if error}<p role="alert">{error}</p>{/if}

{#if data && data.domains.length === 0 && data.ignored_domains.length === 0}
  <div class="card empty">
    <h2>No reports yet</h2>
    {#if mailbox?.configured}
      <p>The fetcher checks the mailbox every {counted(mailbox.fetch_interval_minutes, "minute")}.</p>
      <div class="actions"><WorkButton {api} kind="fetch" settled={mailbox.checked_at} /></div>
    {/if}
    <p class="muted">
      Reports from before can be imported from an archive:
      <code>docker compose exec web python -m dmarc_dashboard import &lt;path&gt;</code>
    </p>
  </div>
{:else if data}
  <div class:refreshing={loading}>
    <div class="kpis">
      <div class="kpi">
        <span class="kpi-label">Messages</span>
        <span class="kpi-value">{count(data.messages)}</span>
        <span class="kpi-foot">{counted(data.reports, "report")} in {counted(shownDays, "day")}</span>
      </div>
      <div class="kpi">
        <span class="kpi-label">DMARC pass rate</span>
        <span class="kpi-value">{rate(data.messages ? data.aligned_pass / data.messages : null)}</span>
        <span class="kpi-foot">{count(data.aligned_pass)} passed</span>
      </div>
      <a class="kpi kpi-link" href={alertsHref}>
        <span class="kpi-label">Open alerts</span>
        <span class="kpi-value">{count(openAlerts)}</span>
        <span class="kpi-foot">
          {(["actionable", "suspicious", "operational"] as const)
            .map((kind) => `${count(data!.alerts[kind])} ${alertKind(kind).label.toLowerCase()}`)
            .join(", ")}
        </span>
      </a>
    </div>

    <div class="domain-cards">
      {#each data.domains as domain (domain.name)}
        <article class="card domain-card" aria-labelledby="domain-{domain.name}">
          <h2 id="domain-{domain.name}"><a href={routeHref({ page: "domain", name: domain.name })}>{domain.name}</a></h2>
          <div class="badges">
            <StatusBadge status={policyStatus(domain.policy_status, domain.pct)} prefix="Policy:" />
            <StatusBadge status={readinessStatus(domain.readiness)} prefix="Readiness:" />
          </div>
          <dl class="figures">
            <div><dt>Pass rate</dt><dd>{rate(domain.pass_rate)}</dd></div>
            <div><dt>Messages</dt><dd>{count(domain.messages)}</dd></div>
            <div>
              <dt>Open alerts</dt>
              <dd>{#if domain.open_alerts > 0}<a href={alertsHref}>{count(domain.open_alerts)}</a>{:else}0{/if}</dd>
            </div>
            <div><dt>Policy</dt><dd><code>{domain.policy ? `p=${domain.policy}${domain.pct !== null && domain.pct < 100 ? ` pct=${domain.pct}` : ""}` : "–"}</code></dd></div>
          </dl>
          <DailyChart days={domain.days} label="Daily messages for {domain.name}" lastReportDay={domain.last_report_day} compact />
          <p class="muted small">
            {domain.last_report_end ? `Last report up to ${day(reportDayOf(domain.last_report_end))}` : "No report yet"}
          </p>
        </article>
      {/each}
    </div>
  </div>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}

{#if data && data.ignored_domains.length > 0}
  <section class="card ignored" aria-labelledby="ignored-heading">
    <h2 id="ignored-heading">Ignored domains</h2>
    <p class="muted small">Not followed: no card, no alerts and no DNS checks. Their reports are kept.</p>
    {#if followError}<p role="alert">{followError}</p>{/if}
    <ul class="items">
      {#each data.ignored_domains as name (name)}
        <li>
          <a href={routeHref({ page: "domain", name })}>{name}</a>
          <button type="button" class="link" disabled={following === name} onclick={() => follow(name)}>Follow again</button>
        </li>
      {/each}
    </ul>
  </section>
{/if}
