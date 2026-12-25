<!--
  @component
  The policy over time as reporters saw it, and whether what they apply matches what the domain
  publishes in DNS now.
-->
<script lang="ts">
  import type { components } from "../../lib/api-types";
  import { moment } from "../../lib/format";
  import Section from "../Section.svelte";

  type Schemas = components["schemas"];
  let {
    history,
    mismatch,
  }: { history: readonly Schemas["PolicyHistory"][]; mismatch: Schemas["PolicyMismatch"] | null } = $props();

  const changes = $derived(history.flatMap((entry) => entry.changes));
  const policyText = (policy: Schemas["Policy"]) =>
    `p=${policy.p} sp=${policy.sp} np=${policy.np} pct=${policy.pct} adkim=${policy.adkim} aspf=${policy.aspf}`;
</script>

<Section title="Policy" count={mismatch?.mismatch ? "mismatch" : undefined}>
  {#if mismatch?.mismatch}
    <div class="alert warn">
      <strong>Reporters apply a different policy than the one published.</strong>
      <ul>
        {#each mismatch.differences as difference (difference.field)}
          <li><code>{difference.field}</code>: published <code>{difference.published}</code>, reported <code>{difference.reported}</code></li>
        {/each}
      </ul>
      {#if mismatch.stale_reporters.length > 0}
        <small>Still on the old policy: {mismatch.stale_reporters.join(", ")}</small>
      {/if}
    </div>
  {/if}
  {#if mismatch?.published || mismatch?.reported}
    <dl class="records">
      {#if mismatch.published}<dt>Published</dt><dd><code>{policyText(mismatch.published)}</code></dd>{/if}
      {#if mismatch.reported}
        <dt>Reported</dt>
        <dd>
          <code>{policyText(mismatch.reported)}</code>
          {#if mismatch.reporter && mismatch.reported_at}<small>by {mismatch.reporter}, {moment(mismatch.reported_at)}</small>{/if}
        </dd>
      {/if}
    </dl>
  {/if}
  {#if changes.length > 0}
    <h3>History</h3>
    <div class="table-scroll">
      <table class="grid">
        <thead>
          <tr><th scope="col">Since</th><th scope="col">Policy</th><th scope="col">Reported by</th></tr>
        </thead>
        <tbody>
          {#each changes as change (change.since + change.signature)}
            <tr>
              <th scope="row" class="nowrap">{moment(change.since)}</th>
              <td><code>{policyText(change)}</code></td>
              <td>{change.reporter}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if !mismatch?.published && !mismatch?.reported}
    <p class="muted">No policy seen in this period.</p>
  {/if}
</Section>
