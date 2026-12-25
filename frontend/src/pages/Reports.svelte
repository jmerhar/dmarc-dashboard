<!--
  @component
  Every report received, the most recent first, by domain and reporter, a page at a time. Each
  opens on its own page. Refreshes itself every minute while visible.
-->
<script lang="ts">
  import { onMount, untrack } from "svelte";
  import type { Api, ReportPage } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, moment, rate } from "../lib/format";
  import { live } from "../lib/live";
  import { routeHref } from "../lib/routes";

  let { api, domain: initial = "" }: { api: Api; /** The domain to show reports for at first. */ domain?: string } = $props();

  const PER_PAGE = 50;

  let domain = $state(untrack(() => initial));
  let reporter = $state("");
  let page = $state(1);
  let domains = $state<string[]>([]);
  let data = $state<ReportPage | null>(null);
  let loading = $state(false);
  let error = $state("");

  async function load(): Promise<void> {
    loading = true;
    const asked = { domain, reporter, page, per_page: PER_PAGE };
    try {
      const answer = await api.reports(asked);
      if (asked.domain !== domain || asked.reporter !== reporter || asked.page !== page) return;
      data = answer;
      error = "";
    } catch (failure) {
      error = errorMessage(failure);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    // The domains for the filter; without them the filter still offers the one asked for.
    api.domains().then((names) => (domains = names), () => undefined);
    return live(load);
  });

  /** Filters start again from the first page. */
  function filter(): void {
    page = 1;
    void load();
  }

  function go(to: number): void {
    page = to;
    void load();
  }

  const pages = $derived(data ? Math.max(1, Math.ceil(data.total / data.per_page)) : 1);
</script>

<h1>Reports</h1>
<div class="toolbar">
  <label>
    Domain
    <select bind:value={domain} onchange={filter}>
      <option value="">All domains</option>
      {#each domains as name (name)}<option value={name}>{name}</option>{/each}
      {#if domain && !domains.includes(domain)}<option value={domain}>{domain}</option>{/if}
    </select>
  </label>
  <label>
    Reporter
    <select bind:value={reporter} onchange={filter}>
      <option value="">All reporters</option>
      {#each data?.reporters ?? [] as name (name)}<option value={name}>{name}</option>{/each}
    </select>
  </label>
</div>
{#if error}<p role="alert">{error}</p>{/if}

{#if data}
  <div class:refreshing={loading}>
    {#if data.reports.length === 0}
      <p class="muted">{domain || reporter ? "No reports match." : "No reports yet."}</p>
    {:else}
      <p class="muted">{count(data.total)} reports</p>
      <div class="table-scroll">
        <table class="grid">
          <thead>
            <tr>
              <th scope="col">Period</th>
              <th scope="col">Domain</th>
              <th scope="col">Reporter</th>
              <th scope="col" class="num">Messages</th>
              <th scope="col" class="num">Passed</th>
              <th scope="col">Policy</th>
            </tr>
          </thead>
          <tbody>
            {#each data.reports as report (report.id)}
              <tr>
                <th scope="row" class="nowrap"><a href={routeHref({ page: "report", id: report.id })}>{moment(report.begin)}</a></th>
                <td>{report.domain}</td>
                <td>{report.org_name}</td>
                <td class="num">{count(report.messages)}</td>
                <td class="num">{rate(report.messages ? report.aligned_pass / report.messages : null)}</td>
                <td>{#if report.p}<code>p={report.p}</code>{:else}–{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if pages > 1}
        <nav class="pager" aria-label="Pages">
          <button type="button" class="secondary" disabled={page <= 1} onclick={() => go(page - 1)}>Newer</button>
          <span>Page {page} of {pages}</span>
          <button type="button" class="secondary" disabled={page >= pages} onclick={() => go(page + 1)}>Older</button>
        </nav>
      {/if}
    {/if}
  </div>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}
