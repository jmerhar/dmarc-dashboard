<!--
  @component
  One report: who sent it and for when, the policy the receiver applied, and every record with
  its authentication results. The XML can be read on the page, and the file downloaded as it
  arrived. A report does not change, so this page loads once.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import type { Api, Report, ReportRecord } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { count, moment, rate, reportDays } from "../lib/format";
  import { routeHref } from "../lib/routes";

  let { api, id }: { api: Api; id: number } = $props();

  let report = $state<Report | null>(null);
  let error = $state("");
  let xml = $state<string | null>(null);
  let xmlError = $state("");
  let xmlLoading = $state(false);

  onMount(async () => {
    try {
      report = await api.report(id);
    } catch (failure) {
      error = errorMessage(failure);
    }
  });

  async function showXml(): Promise<void> {
    if (xml !== null) {
      xml = null;
      return;
    }
    xmlLoading = true;
    xmlError = "";
    try {
      xml = await api.reportXml(id);
    } catch (failure) {
      xmlError = errorMessage(failure);
    } finally {
      xmlLoading = false;
    }
  }

  /** A result's selector and scope, each after a space, or nothing. */
  const extras = (result: ReportRecord["auth_results"][number]) =>
    [result.selector && `s=${result.selector}`, result.scope].map((part) => (part ? ` ${part}` : "")).join("");

  const policyFields = ["p", "sp", "np", "pct", "adkim", "aspf", "fo", "testing", "discovery_method"] as const;
</script>

<p class="crumbs"><a href={routeHref({ page: "reports" })}>Reports</a> / {id}</p>
<h1 tabindex="-1">{report && !error ? `${report.org_name} on ${report.domain}` : "Report"}</h1>
{#if error}
  <p role="alert">{error}</p>
{:else if report}
  <div class="card">
    <dl class="records">
      <dt>Period</dt>
      <dd>{reportDays(report.begin, report.end)}</dd>
      <dt>Domain</dt>
      <dd><a href={routeHref({ page: "domain", name: report.domain })}>{report.domain}</a></dd>
      <dt>Reporter</dt>
      <dd>{report.org_name} {#if report.org_email}<small>{report.org_email}</small>{/if}</dd>
      {#if report.extra_contact_info}<dt>Contact</dt><dd>{report.extra_contact_info}</dd>{/if}
      <dt>Report ID</dt>
      <dd><code>{report.report_id}</code></dd>
      <dt>Messages</dt>
      <dd>{count(report.messages)}, {rate(report.messages ? report.aligned_pass / report.messages : null)} passed DMARC</dd>
      <dt>Received</dt>
      <dd>{moment(report.imported_at)} <small>via {report.source}</small></dd>
      <dt>File</dt>
      <dd><code>{report.file_name}</code></dd>
    </dl>
    {#if report.errors.length > 0}
      <div class="alert warn"><strong>The reporter noted errors:</strong><ul>{#each report.errors as problem, index (index)}<li>{problem}</li>{/each}</ul></div>
    {/if}
    <div class="actions">
      <button type="button" class="secondary" onclick={showXml} disabled={xmlLoading} aria-expanded={xml !== null}>
        {xml === null ? "View the XML" : "Hide the XML"}
      </button>
      <a class="button secondary" href={api.reportFileUrl(report.id)} download={report.file_name}>Download the file</a>
    </div>
    {#if xmlError}<p role="alert">{xmlError}</p>{/if}
    <!-- Focusable so the keyboard can scroll it. -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    {#if xml !== null}<pre class="xml" tabindex="0" aria-label="The report's XML">{xml}</pre>{/if}
  </div>

  <section class="card" aria-labelledby="policy-heading">
    <h2 id="policy-heading">The policy the receiver saw</h2>
    <dl class="policy">
      {#each policyFields as field (field)}
        <div><dt>{field}</dt><dd><code>{report[field] ?? "–"}</code></dd></div>
      {/each}
    </dl>
  </section>

  <section class="card" aria-labelledby="records-heading">
    <h2 id="records-heading">Records<span class="sr-only">, {report.record_rows.length}</span><span class="count" aria-hidden="true">{report.record_rows.length}</span></h2>
    <div class="table-scroll">
      <table class="grid">
        <thead>
          <tr>
            <th scope="col">Source</th>
            <th scope="col" class="num">Messages</th>
            <th scope="col">Disposition</th>
            <th scope="col">DKIM</th>
            <th scope="col">SPF</th>
            <th scope="col">From</th>
            <th scope="col">Authentication results</th>
          </tr>
        </thead>
        <tbody>
          {#each report.record_rows as record, index (index)}
            <tr>
              <th scope="row"><code>{record.source_ip}</code></th>
              <td class="num">{count(record.count)}</td>
              <td>
                {record.disposition}
                {#each record.reasons as reason, at (at)}<br /><small>{String(reason.type ?? "")}{reason.comment ? `: ${String(reason.comment)}` : ""}</small>{/each}
              </td>
              <td class:pos={record.dkim === "pass"} class:neg={record.dkim === "fail"}>{record.dkim ?? "–"}</td>
              <td class:pos={record.spf === "pass"} class:neg={record.spf === "fail"}>{record.spf ?? "–"}</td>
              <td>
                {record.header_from ?? "–"}
                {#if record.envelope_from}<br /><small>envelope {record.envelope_from}</small>{/if}
                {#if record.envelope_to}<br /><small>to {record.envelope_to}</small>{/if}
              </td>
              <td>
                {#each record.auth_results as result, at (at)}
                  <span class="nowrap">
                    {result.kind.toUpperCase()} <code>{result.domain ?? "–"}</code><small>{extras(result)}</small>:
                    <strong class:pos={result.result === "pass"} class:neg={result.result === "fail"}>{result.result}</strong>
                  </span>
                  {#if result.human_result}<small>({result.human_result})</small>{/if}<br />
                {:else}
                  –
                {/each}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{:else}
  <p class="muted">Loading…</p>
{/if}
