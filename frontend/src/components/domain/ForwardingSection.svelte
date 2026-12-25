<!--
  @component
  Failing mail told apart: how much was forwarded or went through a list (genuine mail DMARC
  could not vouch for), how much authenticated as someone else, and how much was forgery.
-->
<script lang="ts">
  import type { ForwardingReport } from "../../lib/api";
  import { count, counted, rate } from "../../lib/format";
  import { forwardingCategory } from "../../lib/labels";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  let { forwarding }: { forwarding: ForwardingReport } = $props();
</script>

<Section title="Forwarding" open={forwarding.failing_messages > 0}>
  {#if forwarding.failing_messages === 0}
    <p class="muted">No failing mail in this period.</p>
  {:else}
    <p>
      {count(forwarding.forwarded_messages)} of {counted(forwarding.failing_messages, "failing message")}
      ({rate(forwarding.forwarded_messages / forwarding.failing_messages)}) look forwarded rather than forged.
    </p>
    <div class="table-scroll">
      <table class="grid">
        <thead>
          <tr>
            <th scope="col">Category</th>
            <th scope="col" class="num">Messages</th>
            <th scope="col" class="num">Sources</th>
          </tr>
        </thead>
        <tbody>
          {#each forwarding.categories as category (category.category)}
            <tr>
              <th scope="row">{forwardingCategory(category.category)} {#if category.forwarding}<span class="tag">forwarding</span>{/if}</th>
              <td class="num">{count(category.messages)}</td>
              <td class="num">{count(category.sources)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if forwarding.sources.length > 0}
      <h3>Busiest sources</h3>
      <ShowMore items={forwarding.sources}>
        {#snippet children(shown)}
          <div class="table-scroll">
            <table class="grid">
              <thead>
                <tr>
                  <th scope="col">Address</th>
                  <th scope="col">Sender</th>
                  <th scope="col">Category</th>
                  <th scope="col" class="num">Messages</th>
                </tr>
              </thead>
              <tbody>
                {#each shown as source (`${source.domain_id} ${source.source_ip} ${source.sender_key} ${source.category}`)}
                  <tr>
                    <th scope="row"><code>{source.source_ip}</code></th>
                    <td>{source.sender_name}</td>
                    <td>{forwardingCategory(source.category)}</td>
                    <td class="num">{count(source.messages)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/snippet}
      </ShowMore>
    {/if}
  {/if}
</Section>
