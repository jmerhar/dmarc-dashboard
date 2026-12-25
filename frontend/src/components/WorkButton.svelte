<!--
  @component
  A button that asks the fetcher to work now: read the mailbox ("fetch") or check every domain's
  DNS ("dns"). The fetcher picks the request up within a minute; until it has, the button says it
  is waiting, from `pending` (the fetcher's own list) or from having just asked. Having asked
  lasts until the work is seen done: `pending` turning false after it was true, or `settled` (when
  the fetcher last did this work) changing; the button can then be pressed again.
-->
<script lang="ts">
  import type { Api, WorkKind } from "../lib/api";
  import { errorMessage } from "../lib/errors";

  let {
    api,
    kind,
    pending = false,
    settled = null,
    secondary = false,
    onRequested,
  }: {
    api: Api;
    kind: WorkKind;
    /** Whether a request of this kind is already waiting for the fetcher. */
    pending?: boolean;
    /** When the fetcher last did this kind of work, such as the time DNS was last checked. */
    settled?: string | null;
    secondary?: boolean;
    onRequested?: () => void;
  } = $props();

  const LABELS = {
    fetch: { idle: "Fetch now", waiting: "Fetch requested", done: "Asked the fetcher to read the mailbox; new reports show up within a few minutes." },
    dns: { idle: "Check DNS now", waiting: "DNS check requested", done: "Asked the fetcher to check DNS; the results show up within a few minutes." },
  };

  let busy = $state(false);
  let asked = $state(false);
  let error = $state("");
  const words = $derived(LABELS[kind]);
  /** Whether the fetcher has listed this request as waiting since it was made. */
  let seenPending = false;
  /** `settled` when the request was made. */
  let settledBefore: string | null = null;

  $effect(() => {
    if (!asked) return;
    if (pending) seenPending = true;
    else if (seenPending || settled !== settledBefore) asked = false;
  });

  async function ask(): Promise<void> {
    busy = true;
    error = "";
    try {
      await api.requestWork(kind);
      seenPending = false;
      settledBefore = settled;
      asked = true;
      onRequested?.();
    } catch (failure) {
      error = errorMessage(failure);
    } finally {
      busy = false;
    }
  }
</script>

<span class="work">
  <button type="button" class:secondary disabled={busy || pending || asked} onclick={ask}>
    {pending || asked ? words.waiting : words.idle}
  </button>
  {#if asked}<span role="status" class="muted">{words.done}</span>{/if}
  {#if error}<span role="alert">{error}</span>{/if}
</span>
