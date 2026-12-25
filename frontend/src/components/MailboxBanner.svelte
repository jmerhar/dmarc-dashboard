<!--
  @component
  What is wrong with the mailbox, if anything, above the dashboard: none set up yet, or the last
  fetch failed to log in or to read it. Nothing when it is fine.
-->
<script lang="ts">
  import type { Mailbox } from "../lib/api";
  import { routeHref } from "../lib/routes";

  let { mailbox }: { mailbox: Mailbox } = $props();

  const settings = routeHref({ page: "settings" });
</script>

{#if mailbox.password_unreadable || mailbox.status === "password_unreadable"}
  <div class="alert bad" role="status">
    <strong>The saved mailbox password can no longer be read.</strong>
    Reports are not fetched until it is entered again. <a href={settings}>Enter it again</a>
  </div>
{:else if !mailbox.configured}
  <p class="alert warn">No mailbox is set up yet — <a href={settings}>Set it up</a></p>
{:else if mailbox.status === "auth_failed" || mailbox.status === "error"}
  <div class="alert bad" role="status">
    <strong>{mailbox.status === "auth_failed" ? "The mailbox refused the login." : "The mailbox could not be read."}</strong>
    {#if mailbox.error}{mailbox.error}{/if}
    <a href={settings}>Check the settings</a>
  </div>
{/if}
