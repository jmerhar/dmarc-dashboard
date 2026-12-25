<!--
  @component
  The period the page covers, as a row of buttons: the last 7, 30, 90 or 365 days. The choice is
  kept on this browser.
-->
<script lang="ts">
  import { PERIODS, choosePeriod } from "../lib/period";

  let { days = $bindable(), onchange }: { days: number; onchange?: (days: number) => void } = $props();

  function pick(choice: number): void {
    days = choice;
    choosePeriod(choice);
    onchange?.(choice);
  }
</script>

<div class="toolbar">
  <div class="segmented" role="group" aria-label="Period">
    {#each PERIODS as choice (choice)}
      <button type="button" class="secondary" aria-pressed={days === choice} onclick={() => pick(choice)}>
        {choice} days
      </button>
    {/each}
  </div>
</div>
