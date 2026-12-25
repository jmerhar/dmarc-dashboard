<!--
  @component
  The DKIM keys mail for the domain was signed with: each selector and signing domain, how often
  its signature verified, and who signs with it.
-->
<script lang="ts">
  import type { DkimSelector } from "../../lib/api";
  import { count, day, rate } from "../../lib/format";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  let { selectors }: { selectors: readonly DkimSelector[] } = $props();
</script>

<Section title="DKIM selectors" count={selectors.length} open={false}>
  {#if selectors.length === 0}
    <p class="muted">No DKIM signatures in this period.</p>
  {:else}
    <ShowMore items={selectors}>
      {#snippet children(shown)}
        <div class="table-scroll">
          <table class="grid">
            <thead>
              <tr>
                <th scope="col">Selector</th>
                <th scope="col">Signing domain</th>
                <th scope="col" class="num">Messages</th>
                <th scope="col" class="num">Verified</th>
                <th scope="col">Senders</th>
                <th scope="col">Seen</th>
              </tr>
            </thead>
            <tbody>
              {#each shown as selector (JSON.stringify([selector.domain_id, selector.signing_domain, selector.selector]))}
                <tr>
                  <th scope="row"><code>{selector.selector ?? "(none)"}</code></th>
                  <td><code>{selector.signing_domain}</code></td>
                  <td class="num">{count(selector.messages)}</td>
                  <td class="num">{rate(selector.messages ? selector.passed / selector.messages : null)}</td>
                  <td>{selector.senders.join(", ")}</td>
                  <td class="nowrap">{day(selector.first_seen.slice(0, 10))} – {day(selector.last_seen.slice(0, 10))}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/snippet}
    </ShowMore>
  {/if}
</Section>
