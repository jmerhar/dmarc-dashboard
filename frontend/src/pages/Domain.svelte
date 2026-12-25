<!--
  @component
  One domain in depth over the chosen period, most important first: its policy and readiness, its
  mail per day, what needs attention, who sends as it, and then the detail behind those.
  Refreshes itself every minute while visible.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import DailyChart from "../components/DailyChart.svelte";
  import CoverageSection from "../components/domain/CoverageSection.svelte";
  import DnsSection from "../components/domain/DnsSection.svelte";
  import FailingSources from "../components/domain/FailingSources.svelte";
  import Findings from "../components/domain/Findings.svelte";
  import ForwardingSection from "../components/domain/ForwardingSection.svelte";
  import PolicySection from "../components/domain/PolicySection.svelte";
  import ReadinessSection from "../components/domain/ReadinessSection.svelte";
  import SelectorsSection from "../components/domain/SelectorsSection.svelte";
  import SendersTable from "../components/domain/SendersTable.svelte";
  import SubdomainsSection from "../components/domain/SubdomainsSection.svelte";
  import PeriodPicker from "../components/PeriodPicker.svelte";
  import StatusBadge from "../components/StatusBadge.svelte";
  import { ApiError, type Api, type DomainData } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, counted, rate } from "../lib/format";
  import { policyStatus, readinessStatus } from "../lib/labels";
  import { latest } from "../lib/latest";
  import { live } from "../lib/live";
  import { chosenPeriod } from "../lib/period";
  import { routeHref } from "../lib/routes";

  let { api, name }: { api: Api; name: string } = $props();

  let days = $state(chosenPeriod());
  let data = $state<DomainData | null>(null);
  let loading = $state(false);
  let error = $state("");
  let missing = $state(false);

  const requests = latest();

  async function load(): Promise<void> {
    const current = requests.next();
    loading = true;
    try {
      const answer = await api.domain(name, days);
      if (!current()) return;
      data = answer;
      missing = false;
      error = "";
    } catch (failure) {
      if (!current()) return;
      if (failure instanceof ApiError && failure.status === 404) missing = true;
      else error = errorMessage(failure);
    } finally {
      if (current()) loading = false;
    }
  }

  onMount(() => live(load));

  let confirming = $state(false);
  let changing = $state(false);
  let ignoreError = $state("");

  /** Ignore the domain or follow it again, then reload to show what that changed. */
  async function setIgnored(ignored: boolean): Promise<void> {
    changing = true;
    ignoreError = "";
    try {
      await api.ignoreDomain(name, ignored);
      confirming = false;
      await load();
    } catch (failure) {
      ignoreError = errorMessage(failure);
    } finally {
      changing = false;
    }
  }

  const policy = $derived(data?.core.policies[0] ?? null);
  const totals = $derived(data?.core.totals);
</script>

<p class="crumbs"><a href={routeHref({ page: "overview" })}>Overview</a> / {name}</p>
<h1 tabindex="-1">{name}</h1>

{#if missing}
  <p role="alert">No reports have arrived for {name}.</p>
{:else}
  {#if data?.ignored}
    <div class="alert warn">
      <strong>This domain is ignored.</strong> It has no card on the overview, raises no alerts and its DNS is not checked;
      its reports are kept.
      <button type="button" class="link" disabled={changing} onclick={() => setIgnored(false)}>Follow it again</button>
    </div>
  {/if}
  {#if data}
    <div class="badges">
      <StatusBadge status={policyStatus(policy?.status, policy?.pct)} prefix="Policy:" />
      <StatusBadge status={readinessStatus(data.readiness?.verdict)} prefix="Readiness:" />
      {#if policy}<code>p={policy.p} sp={policy.sp} pct={policy.pct}</code>{/if}
      <a href={routeHref({ page: "reports", domain: data.name })}>Its reports</a>
    </div>
  {/if}
  <PeriodPicker bind:days onchange={() => void load()} />
  {#if error}<p role="alert">{error}</p>{/if}
  {#if ignoreError}<p role="alert">{ignoreError}</p>{/if}

  {#if data && totals}
    <div class:refreshing={loading}>
      <div class="kpis">
        <div class="kpi">
          <span class="kpi-label">Messages</span>
          <span class="kpi-value">{count(totals.messages)}</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">DMARC pass rate</span>
          <span class="kpi-value">{rate(totals.messages ? totals.aligned_pass / totals.messages : null)}</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">Failed</span>
          <span class="kpi-value">{count(totals.fail)}</span>
          <span class="kpi-foot">{count(data.core.spoofing_messages)} with nothing authenticated</span>
        </div>
        <div class="kpi">
          <span class="kpi-label">Reports</span>
          <span class="kpi-value">{count(data.core.overview.reports)}</span>
          <span class="kpi-foot">from {counted(data.core.overview.reporters.length, "reporter")}</span>
        </div>
      </div>

      <section class="card" aria-labelledby="daily-heading">
        <h2 id="daily-heading">Messages per day</h2>
        <DailyChart days={data.days} label="Daily messages for {data.name}" lastReportDay={data.last_report_day} />
      </section>

      <Findings flags={data.core.flags} alerts={data.alerts} />
      <SendersTable {api} senders={data.senders} onChanged={() => void load()} />
      <ReadinessSection readiness={data.readiness} />
      <FailingSources subnets={data.failing_subnets} countries={data.countries} />
      <ForwardingSection forwarding={data.forwarding} />
      <DnsSection {api} dns={data.dns} />
      <PolicySection history={data.core.policy_history} mismatch={data.mismatch} />
      <CoverageSection coverage={data.coverage} />
      <SelectorsSection selectors={data.selectors} />
      <SubdomainsSection subdomains={data.subdomains} />
      {#if !data.ignored}
        <div class="card ignore">
          {#if confirming}
            <p>
              Ignore {data.name}? Its open alerts resolve, it raises no new ones, its DNS is no longer checked and it leaves
              the overview. Its reports are kept, and it can be followed again.
            </p>
            <div class="actions">
              <button type="button" class="danger" disabled={changing} onclick={() => setIgnored(true)}>Ignore {data.name}</button>
              <button type="button" class="secondary" onclick={() => (confirming = false)}>Cancel</button>
            </div>
          {:else}
            <p class="muted small">Not your domain, or no longer in use? Ignoring it stops its alerts and DNS checks.</p>
            <div class="actions"><button type="button" class="secondary" onclick={() => (confirming = true)}>Ignore this domain</button></div>
          {/if}
        </div>
      {/if}
    </div>
  {:else if !error}
    <p class="muted">Loading…</p>
  {/if}
{/if}
