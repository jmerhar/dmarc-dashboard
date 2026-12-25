<!--
  @component
  The first run, in three steps: the administrator's account (which logs in), the mailbox reports
  are read from, and where alerts go. The last two can be skipped and done later on the settings
  page; once the account exists, a reload opens the dashboard rather than this.
-->
<script lang="ts">
  import { SetupForm } from "@jmerhar/jigkit/auth/svelte";
  import AlertsForm from "../components/AlertsForm.svelte";
  import MailboxForm from "../components/MailboxForm.svelte";
  import type { Api, Me } from "../lib/api";
  import { errorMessage } from "../lib/errors";

  let { api, onAccount, onDone }: {
    api: Api;
    /** Called with the account once it is made and logged in. */
    onAccount: (me: Me) => void;
    /** Called when the last step is finished or skipped. */
    onDone: () => void;
  } = $props();

  const STEPS = ["Account", "Mailbox", "Alerts"];
  let step = $state(0);
</script>

<main class="wizard">
  <ol class="steps" aria-label="Setup steps">
    {#each STEPS as name, index (name)}
      <li aria-current={index === step ? "step" : undefined} class:done={index < step}>{name}</li>
    {/each}
  </ol>

  {#if step === 0}
    <SetupForm
      labels={{
        heading: "Welcome",
        intro: "Make the administrator's account. Whoever opens a new installation first makes it, so finish this before anyone else can reach the app.",
        name: "Name",
        login: "Username",
        password: "Password",
        passwordHint: "At least 10 characters.",
        submit: "Create the account",
        submitting: "Saving…",
      }}
      setUp={async (details) => onAccount(await api.setUp(details))}
      {errorMessage}
      onDone={() => (step = 1)}
    />
  {:else if step === 1}
    <h1>Connect the mailbox</h1>
    <p class="lead">
      DMARC aggregate reports arrive by email. Point the app at the mailbox and folders they land in, and it
      reads them from there.
    </p>
    <MailboxForm {api} submitLabel="Save and continue" onSaved={() => (step = 2)}>
      {#snippet actions()}
        <button type="button" class="link" onclick={() => (step = 2)}>Skip for now</button>
      {/snippet}
    </MailboxForm>
  {:else}
    <h1>Alerts</h1>
    <p class="lead">
      Get a message when a domain's reports show trouble, such as a sender failing DMARC or reports that stop
      arriving. Optional; the dashboard shows the alerts either way.
    </p>
    <AlertsForm {api} submitLabel="Finish" onSaved={onDone}>
      {#snippet actions()}
        <button type="button" class="link" onclick={onDone}>Skip for now</button>
      {/snippet}
    </AlertsForm>
  {/if}
</main>
