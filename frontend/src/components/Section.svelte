<!--
  @component
  One part of a long page under its heading, which folds it away. Open unless `open` is false;
  `count` puts a number beside the heading, such as how many findings there are; the heading's
  accessible name reads it after a comma ("Senders, 2").
-->
<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    title,
    count,
    open = true,
    children,
  }: { title: string; count?: number | string; open?: boolean; children: Snippet } = $props();

  const id = $derived(`section-${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`);
</script>

<section class="card fold" aria-labelledby={id}>
  <details {open}>
    <summary><h2 id={id}>{title}{#if count !== undefined}<span class="sr-only">, {count}</span><span class="count" aria-hidden="true">{count}</span>{/if}</h2></summary>
    <div class="fold-body">{@render children()}</div>
  </details>
</section>
