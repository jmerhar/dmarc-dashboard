<!--
  @component
  Every report received, the most recent first, by domain and reporter, a page at a time. Each
  opens on its own page. Refreshes itself every minute while visible.
-->
<script lang="ts">
  import { onMount, untrack } from "svelte";
  import type { Api, ReportPage } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, counted, rate, reportDays } from "../lib/format";
  import { latest } from "../lib/latest";
  import { live } from "../lib/live";
  import { routeHref } from "../lib/routes";

  let {
    api,
    domain = "",
    reporter = "",
    page = 1,
  }: {
    api: Api;
    /** The domain to show reports for, from the address; every domain without one. */
    domain?: string;
    /** The reporter to show reports from, from the address; every reporter without one. */
    reporter?: string;
    /** The page shown, from the address; the first without one. */
    page?: number;
  } = $props();

  const PER_PAGE = 50;

  let domains = $state<string[]>([]);
  let data = $state<ReportPage | null>(null);
  let loading = $state(false);
  let error = $state("");
  const requests = latest();

  async function load(query: { domain: string; reporter: string; page: number }): Promise<void> {
    const current = requests.next();
    loading = true;
    try {
      const answer = await api.reports({ ...query, per_page: PER_PAGE });
      if (!current()) return;
      data = answer;
      error = "";
    } catch (failure) {
      if (current()) error = errorMessage(failure);
    } finally {
      if (current()) loading = false;
    }
  }

  onMount(() => {
    // The domains for the filter; without them the filter still offers the one asked for.
    api.domains().then((names) => (domains = names), () => undefined);
  });

  /** The filters and page as one value, which changes only when one of them does. */
  const shown = $derived(JSON.stringify([domain, reporter, page]));

  // The filters and page live in the address, so a reload or Back keeps them; each change loads
  // at once and keeps refreshing from there.
  $effect(() => {
    void shown;
    return untrack(() => {
      const query = { domain, reporter, page };
      return live(() => load(query));
    });
  });

  /** Show other reports: a change of filter starts again from the first page. */
  function go(to: { domain?: string; reporter?: string; page?: number }): void {
    const next = { domain, reporter, page: 1, ...to };
    location.hash = routeHref({
      page: "reports",
      domain: next.domain || undefined,
      reporter: next.reporter || undefined,
      number: next.page,
    });
  }

  const pages = $derived(data ? Math.max(1, Math.ceil(data.total / data.per_page)) : 1);
  const reporters = $derived(data?.reporters ?? []);
</script>

<h1 tabindex="-1">Reports</h1>
<div class="toolbar">
  <label>
    Domain
    <select value={domain} onchange={(event) => go({ domain: event.currentTarget.value })}>
      <option value="">All domains</option>
      {#each domains as name (name)}<option value={name}>{name}</option>{/each}
      {#if domain && !domains.includes(domain)}<option value={domain}>{domain}</option>{/if}
    </select>
  </label>
  <label>
    Reporter
    <select value={reporter} onchange={(event) => go({ reporter: event.currentTarget.value })}>
      <option value="">All reporters</option>
      {#each reporters as name (name)}<option value={name}>{name}</option>{/each}
      {#if reporter && !reporters.includes(reporter)}<option value={reporter}>{reporter}</option>{/if}
    </select>
  </label>
</div>
{#if error}<p role="alert">{error}</p>{/if}

{#if data}
  <div class:refreshing={loading}>
    {#if data.reports.length === 0}
      <p class="muted">{domain || reporter ? "No reports match." : "No reports yet."}</p>
    {:else}
      <p class="muted">{counted(data.total, "report")}</p>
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
                <th scope="row" class="nowrap"><a href={routeHref({ page: "report", id: report.id })}>{reportDays(report.begin, report.end)}</a></th>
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
          <button type="button" class="secondary" disabled={page <= 1} onclick={() => go({ page: page - 1 })}>Newer</button>
          <span>Page {page} of {pages}</span>
          <button type="button" class="secondary" disabled={page >= pages} onclick={() => go({ page: page + 1 })}>Older</button>
        </nav>
      {/if}
    {/if}
  </div>
{:else if !error}
  <p class="muted">Loading…</p>
{/if}
