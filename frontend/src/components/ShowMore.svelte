<!--
  @component
  The first `limit` of a long list, with a button to show the rest: `children` renders the items
  it is given. Keeps a table short enough to scan without hiding anything for good.
-->
<script lang="ts" generics="T">
  import type { Snippet } from "svelte";

  let { items, limit = 10, children }: { items: readonly T[]; limit?: number; children: Snippet<[readonly T[]]> } = $props();

  let all = $state(false);
  const shown = $derived(all ? items : items.slice(0, limit));
</script>

{@render children(shown)}
{#if items.length > limit}
  <button type="button" class="link more" onclick={() => (all = !all)}>
    {all ? "Show fewer" : `Show all ${items.length.toLocaleString("en-GB")}`}
  </button>
{/if}
