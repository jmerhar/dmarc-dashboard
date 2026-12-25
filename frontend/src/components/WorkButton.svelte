<!--
  @component
  A button that asks the fetcher to work now: read the mailbox ("fetch") or check every domain's
  DNS ("dns"). The fetcher picks the request up within a minute; until it has, the button says it
  is waiting, from `pending` (the fetcher's own list) or from having just asked.
-->
<script lang="ts">
  import type { Api, WorkKind } from "../lib/api";
  import { errorMessage } from "../lib/errors";

  let {
    api,
    kind,
    pending = false,
    secondary = false,
    onRequested,
  }: {
    api: Api;
    kind: WorkKind;
    /** Whether a request of this kind is already waiting for the fetcher. */
    pending?: boolean;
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

  async function ask(): Promise<void> {
    busy = true;
    error = "";
    try {
      await api.requestWork(kind);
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
