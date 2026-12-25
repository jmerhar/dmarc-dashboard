<!--
  @component
  The domain's DNS as the fetcher last checked it: what is wrong first, by severity, then the
  records themselves, and what changed since the check before. "Check DNS now" asks the fetcher
  to check again.
-->
<script lang="ts">
  import type { Api, DnsFinding, DnsResult, DomainData } from "../../lib/api";
  import { moment } from "../../lib/format";
  import { severity, severityRank } from "../../lib/labels";
  import Section from "../Section.svelte";
  import StatusBadge from "../StatusBadge.svelte";
  import WorkButton from "../WorkButton.svelte";

  let { api, dns }: { api: Api; dns: DomainData["dns"] } = $props();

  const result = $derived(dns ? (dns.result as unknown as DnsResult) : null);
  const changes = $derived(dns ? (dns.changes as unknown as DnsFinding[]) : []);
  const findings = $derived(result ? [...(result.findings ?? [])].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)) : []);
  const problems = $derived(findings.filter((finding) => finding.severity !== "info").length);
  const dkim = $derived(Object.entries(result?.dkim ?? {}));
</script>

<Section title="DNS" count={problems || undefined}>
  <div class="section-actions">
    {#if dns}<small>Checked {moment(dns.checked_at)}</small>{:else}<span class="muted">Not checked yet.</span>{/if}
    <WorkButton {api} kind="dns" secondary />
  </div>
  {#if result}
    {#if findings.length > 0}
      <ul class="items">
        {#each findings as finding, index (index)}
          <li><StatusBadge status={severity(finding.severity)} prefix="Severity:" /> {finding.message}</li>
        {/each}
      </ul>
    {:else}
      <p class="muted">No findings: the records look right.</p>
    {/if}
    <dl class="records">
      <dt>DMARC</dt>
      <dd>
        <code>{result.dmarc_record ?? "none"}</code>
        {#if result.dmarc_inherited_from}<small>inherited from {result.dmarc_inherited_from}</small>{/if}
      </dd>
      <dt>SPF</dt>
      <dd>
        <code>{result.spf_record ?? "none"}</code>
        {#if result.spf_lookups !== null && result.spf_lookups !== undefined}<small>{result.spf_lookups} of 10 DNS lookups</small>{/if}
      </dd>
      {#each dkim as [selector, record] (selector)}
        <dt>DKIM <code>{selector}</code></dt>
        <dd><code>{record ?? "none"}</code></dd>
      {/each}
      <dt>MX</dt>
      <dd>{#each result.mx ?? [] as host (host)}<code>{host}</code><br />{:else}<code>none</code>{/each}</dd>
      <dt>MTA-STS</dt>
      <dd><code>{result.mta_sts ?? "none"}</code></dd>
      <dt>TLS-RPT</dt>
      <dd><code>{result.tls_rpt ?? "none"}</code></dd>
    </dl>
    {#if result.failed_checks?.length}
      <p class="muted">These checks could not finish: {result.failed_checks.join(", ")}.</p>
    {/if}
    {#if changes.length > 0}
      <h3>Changed since the check before</h3>
      <ul class="items">
        {#each changes as change, index (index)}
          <li><StatusBadge status={severity(change.severity)} prefix="Severity:" /> {change.message}</li>
        {/each}
      </ul>
    {/if}
  {/if}
</Section>
