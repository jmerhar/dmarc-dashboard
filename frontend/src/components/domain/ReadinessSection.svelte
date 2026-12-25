<!--
  @component
  Whether the domain could move to a stricter policy: the verdict and why, what each next change
  would block of the domain's own mail and of the rest, and which of its own senders still fail.
-->
<script lang="ts">
  import type { Readiness } from "../../lib/api";
  import { count, counted, rate } from "../../lib/format";
  import { readinessStatus } from "../../lib/labels";
  import Section from "../Section.svelte";
  import StatusBadge from "../StatusBadge.svelte";

  let { readiness }: { readiness: Readiness | null } = $props();
</script>

<Section title="Enforcement readiness">
  {#if !readiness}
    <p class="muted">No mail in this period to judge by.</p>
  {:else}
    <p>
      <StatusBadge status={readinessStatus(readiness.verdict)} />
      {rate(readiness.legitimate_rate)} of the domain's own mail passed DMARC ({count(readiness.legitimate_aligned)} of
      {counted(readiness.legitimate_messages, "message")}).
    </p>
    {#if readiness.reasons.length > 0}
      <ul class="items">
        {#each readiness.reasons as reason (reason.code)}<li>{reason.message}</li>{/each}
      </ul>
    {/if}
    {#if readiness.steps.length > 0}
      <div class="table-scroll">
        <table class="grid">
          <caption class="sr-only">What each change would do</caption>
          <thead>
            <tr>
              <th scope="col">Change</th>
              <th scope="col" class="num">Own mail it would block</th>
              <th scope="col" class="num">Other mail it would block</th>
              <th scope="col">Own senders affected</th>
            </tr>
          </thead>
          <tbody>
            {#each readiness.steps as step (step.change)}
              <tr>
                <th scope="row"><code>{step.change}</code></th>
                <td class="num" class:neg={step.legitimate_messages > 0}>{count(step.legitimate_messages)}</td>
                <td class="num">{count(step.other_messages)}</td>
                <td>{step.legitimate_senders.join(", ") || "–"}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if readiness.failing_senders.length > 0}
      <h3>Own senders with failing mail</h3>
      <ul class="items">
        {#each readiness.failing_senders as sender (sender.key)}
          <li>{sender.name}: {count(sender.failing)} of {counted(sender.messages, "message")} failed</li>
        {/each}
      </ul>
    {/if}
  {/if}
</Section>
