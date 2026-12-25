<!--
  @component
  A share as a thin bar with its percentage beside it, for a table cell: how much of a sender's
  mail passed DMARC, say. The number is the reading; the bar only lets a column be scanned.
-->
<script lang="ts">
  import { rate } from "../lib/format";

  let { value }: { value: number | null } = $props();
</script>

<span class="rate">
  <span class="rate-value">{rate(value)}</span>
  {#if value !== null}
    <span class="rate-track" aria-hidden="true"><span class="rate-fill" style:width="{Math.round(value * 100)}%"></span></span>
  {/if}
</span>
