<!--
  @component
  The home page: what the reports say, and above it anything wrong with the mailbox they are read
  from.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import MailboxBanner from "../components/MailboxBanner.svelte";
  import type { Api, Mailbox } from "../lib/api";
  import { errorMessage } from "../lib/errors";

  let { api }: { api: Api } = $props();

  let mailbox = $state<Mailbox | null>(null);
  let error = $state("");

  onMount(async () => {
    try {
      mailbox = (await api.settings()).mailbox;
    } catch (failure) {
      error = errorMessage(failure);
    }
  });
</script>

<h1>Overview</h1>
{#if error}<p role="alert">{error}</p>{/if}
{#if mailbox}<MailboxBanner {mailbox} />{/if}
<p class="muted">Reports will appear here once the fetcher has read them.</p>
