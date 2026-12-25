<!--
  @component
  Who reports on the domain and how completely: each reporter's reports and messages, how many
  days between its first and last report it covered, the runs of days it missed (listed only for
  one that reports most days), and when it last reported.
-->
<script lang="ts">
  import type { components } from "../../lib/api-types";
  import { count, dayRange, moment, rate } from "../../lib/format";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  let { coverage }: { coverage: components["schemas"]["DomainCoverage"] | null } = $props();

  const reporters = $derived(coverage?.reporters ?? []);
</script>

<Section title="Reporter coverage" count={reporters.length} open={false}>
  {#if reporters.length === 0}
    <p class="muted">No reports in this period.</p>
  {:else}
    <ShowMore items={reporters}>
      {#snippet children(shown)}
        <div class="table-scroll">
          <table class="grid">
            <thead>
              <tr>
                <th scope="col">Reporter</th>
                <th scope="col" class="num">Reports</th>
                <th scope="col" class="num">Messages</th>
                <th scope="col" class="num">Days covered</th>
                <th scope="col">Gaps</th>
                <th scope="col">Last report up to</th>
              </tr>
            </thead>
            <tbody>
              {#each shown as reporter (reporter.org_name)}
                <tr>
                  <th scope="row">{reporter.org_name} {#if reporter.daily}<span class="tag">daily</span>{/if}</th>
                  <td class="num">{count(reporter.reports)}</td>
                  <td class="num">{count(reporter.messages)}</td>
                  <td class="num">{rate(reporter.regularity)}</td>
                  <td>
                    {#each reporter.gaps as gap (gap.first)}
                      <span class="nowrap">{dayRange(gap.first, gap.last)} ({gap.days} {gap.days === 1 ? "day" : "days"})</span><br />
                    {:else}
                      –
                    {/each}
                    {#if reporter.overlaps.length > 0}<small>{reporter.overlaps.length} overlapping reports</small>{/if}
                  </td>
                  <td class="nowrap">{moment(reporter.last_end)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/snippet}
    </ShowMore>
  {/if}
</Section>
