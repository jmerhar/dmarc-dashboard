<!--
  @component
  Where the mail that failed DMARC came from: the address ranges sending it, with
  the country and network of each, and the countries.
-->
<script lang="ts">
  import type { components } from "../../lib/api-types";
  import { count, country, network } from "../../lib/format";
  import GeoCredit from "../GeoCredit.svelte";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  type Schemas = components["schemas"];
  let { subnets, countries }: { subnets: readonly Schemas["FailingSubnet"][]; countries: readonly Schemas["CountryTotal"][] } =
    $props();
</script>

<Section title="Failing sources" count={subnets.length}>
  {#if subnets.length === 0}
    <p class="muted">No failing mail from any address range in this period.</p>
  {:else}
    <div class="split">
      <div>
        <h3>Address ranges</h3>
        <ShowMore items={subnets}>
          {#snippet children(shown)}
            <div class="table-scroll">
              <table class="grid">
                <thead>
                  <tr>
                    <th scope="col">Range</th>
                    <th scope="col">Country</th>
                    <th scope="col">Network</th>
                    <th scope="col" class="num">Addresses</th>
                    <th scope="col" class="num">Messages</th>
                  </tr>
                </thead>
                <tbody>
                  {#each shown as subnet (subnet.subnet)}
                    <tr>
                      <th scope="row"><code>{subnet.subnet}</code><br /><small>e.g. {subnet.representative_ip}</small></th>
                      <td>{country(subnet.country)}</td>
                      <td>{network(subnet.asn, subnet.as_org)}</td>
                      <td class="num">{count(subnet.sources)}</td>
                      <td class="num">{count(subnet.messages)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/snippet}
        </ShowMore>
      </div>
      <div>
        <h3>Countries</h3>
        <ShowMore items={countries}>
          {#snippet children(shown)}
            <div class="table-scroll">
              <table class="grid">
                <thead>
                  <tr>
                    <th scope="col">Country</th>
                    <th scope="col" class="num">Ranges</th>
                    <th scope="col" class="num">Messages</th>
                  </tr>
                </thead>
                <tbody>
                  {#each shown as total (total.country)}
                    <tr>
                      <th scope="row">{country(total.country)}</th>
                      <td class="num">{count(total.ranges)}</td>
                      <td class="num">{count(total.messages)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/snippet}
        </ShowMore>
      </div>
    </div>
    <GeoCredit />
  {/if}
</Section>
