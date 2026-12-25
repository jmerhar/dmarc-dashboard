<!--
  @component
  Each subdomain of the domain that mail claimed to come from (mail from the domain's own name is
  not listed), with how much of it passed DMARC and the subdomain policy that applied.
-->
<script lang="ts">
  import type { SubdomainTraffic } from "../../lib/api";
  import { count } from "../../lib/format";
  import RateBar from "../RateBar.svelte";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  let { subdomains }: { subdomains: readonly SubdomainTraffic[] } = $props();
</script>

<Section title="Subdomains" count={subdomains.length} open={false}>
  {#if subdomains.length === 0}
    <p class="muted">No mail in this period.</p>
  {:else}
    <ShowMore items={subdomains}>
      {#snippet children(shown)}
        <div class="table-scroll">
          <table class="grid">
            <thead>
              <tr>
                <th scope="col">From</th>
                <th scope="col" class="num">Messages</th>
                <th scope="col">Passed DMARC</th>
                <th scope="col">Policy</th>
              </tr>
            </thead>
            <tbody>
              {#each shown as subdomain (`${subdomain.domain_id} ${subdomain.header_from}`)}
                <tr>
                  <th scope="row"><code>{subdomain.header_from}</code></th>
                  <td class="num">{count(subdomain.messages)}</td>
                  <td><RateBar value={subdomain.pass_rate} /></td>
                  <td><code>sp={subdomain.sp} np={subdomain.np}</code></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/snippet}
    </ShowMore>
  {/if}
</Section>
