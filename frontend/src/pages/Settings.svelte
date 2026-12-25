<!--
  @component
  The settings: the mailbox reports are read from (with how it answered last), where alerts go
  and the thresholds that raise them, and whether source addresses are looked up.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import AlertsForm from "../components/AlertsForm.svelte";
  import MailboxForm from "../components/MailboxForm.svelte";
  import type { Api, Settings } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { moment } from "../lib/format";

  let { api }: { api: Api } = $props();

  let settings = $state<Settings | null>(null);
  let error = $state("");
  let mailboxNotice = $state("");
  let alertsNotice = $state("");
  let lookupsNotice = $state("");
  let lookupsError = $state("");
  let geoip = $state(false);
  let rdns = $state(false);

  onMount(async () => {
    try {
      settings = await api.settings();
      geoip = settings.enrichment.geoip_enabled;
      rdns = settings.enrichment.rdns_enabled;
    } catch (failure) {
      error = errorMessage(failure);
    }
  });

  async function saveLookups(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    lookupsNotice = lookupsError = "";
    try {
      settings!.enrichment = await api.saveEnrichment({ geoip_enabled: geoip, rdns_enabled: rdns });
      lookupsNotice = "Saved.";
    } catch (failure) {
      lookupsError = errorMessage(failure);
    }
  }
</script>

<h1 tabindex="-1">Settings</h1>
{#if error}<p role="alert">{error}</p>{/if}

{#if settings}
  {@const mailbox = settings.mailbox}
  <section aria-labelledby="mailbox-heading">
    <h2 id="mailbox-heading">Mailbox</h2>
    {#if mailbox.password_unreadable}
      <div class="alert bad"><strong>The saved password can no longer be read.</strong> Enter it again below.</div>
    {:else if !mailbox.configured}
      <p class="muted">No mailbox is set up yet; reports are read from the one entered here.</p>
    {:else if mailbox.status === "auth_failed" || mailbox.status === "error"}
      <div class="alert bad">
        <strong>{mailbox.status === "auth_failed" ? "The mailbox refused the login." : "The mailbox could not be read."}</strong>
        {#if mailbox.error}{mailbox.error}{/if}
        {#if mailbox.checked_at}<small>Checked {moment(mailbox.checked_at)}.</small>{/if}
      </div>
    {:else if mailbox.status === "ok" && mailbox.checked_at}
      <p class="muted">Last read {moment(mailbox.checked_at)}.</p>
    {:else}
      <p class="muted">Not read yet; the fetcher reads it shortly.</p>
    {/if}
    <MailboxForm
      {api}
      {mailbox}
      onSaved={(saved) => {
        settings!.mailbox = saved;
        mailboxNotice = "Mailbox saved; the fetcher reads it shortly.";
      }}
    />
    {#if mailboxNotice}<p role="status">{mailboxNotice}</p>{/if}
  </section>

  <section aria-labelledby="alerts-heading">
    <h2 id="alerts-heading">Alerts</h2>
    <AlertsForm
      {api}
      alerts={settings.alerts}
      thresholds
      onSaved={(saved) => {
        settings!.alerts = saved;
        alertsNotice = "Alerts saved.";
      }}
    />
    {#if alertsNotice}<p role="status">{alertsNotice}</p>{/if}
  </section>

  <section aria-labelledby="lookups-heading">
    <h2 id="lookups-heading">Lookups</h2>
    <form class="card" onsubmit={saveLookups}>
      <label><input type="checkbox" bind:checked={geoip} />Look up the country and network of each sending address</label>
      <label><input type="checkbox" bind:checked={rdns} />Look up the host name (reverse DNS) of each sending address</label>
      <p><small><a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">{settings.enrichment.attribution}</a></small></p>
      {#if lookupsError}<p role="alert">{lookupsError}</p>{/if}
      {#if lookupsNotice}<p role="status">{lookupsNotice}</p>{/if}
      <div class="actions"><button type="submit">Save</button></div>
    </form>
  </section>
{/if}
