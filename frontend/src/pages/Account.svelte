<!--
  @component
  The logged-in person's own account: their name, this browser's theme, their password and their
  passkeys.
-->
<script lang="ts">
  import { PasskeyList } from "@jmerhar/jigkit/auth/svelte";
  import type { Authenticator } from "@jmerhar/jigkit/passkeys";
  import { onMount } from "svelte";
  import type { Api, Me, Passkey } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { moment } from "../lib/format";
  import { preferences } from "../lib/preferences.svelte";
  import { chooseTheme } from "../lib/theme";

  let { api, authenticator, me = $bindable() }: { api: Api; authenticator: Authenticator; me: Me } = $props();

  // The form starts from the account as it is, and is the person's to change from there.
  let name = $state(me.name);
  let current = $state("");
  let next = $state("");
  let passkeys = $state<Passkey[]>([]);
  let error = $state("");
  let notice = $state("");

  function done(text: string): void {
    error = "";
    notice = text;
  }

  function failed(failure: unknown): void {
    notice = "";
    error = errorMessage(failure);
  }

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    try {
      me = await api.updateAccount({ name });
      done("Saved.");
    } catch (failure) {
      failed(failure);
    }
  }

  async function changePassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    try {
      await api.changePassword(current, next);
      current = next = "";
      done("Password changed; every other browser is logged out.");
    } catch (failure) {
      failed(failure);
    }
  }

  onMount(async () => {
    try {
      passkeys = await api.passkeys();
    } catch (failure) {
      failed(failure);
    }
  });
</script>

<h1 tabindex="-1">Account</h1>
{#if error}<p role="alert">{error}</p>{/if}
{#if notice}<p role="status">{notice}</p>{/if}

<form class="card" onsubmit={save}>
  <label>Name<input bind:value={name} required maxlength="100" autocomplete="name" /></label>
  <label>
    Theme
    <select bind:value={preferences.theme} onchange={() => chooseTheme(preferences.theme)}>
      <option value="auto">As the device</option>
      <option value="light">Light</option>
      <option value="dark">Dark</option>
    </select>
    <small>Kept on this browser.</small>
  </label>
  <div class="actions"><button type="submit">Save</button></div>
</form>

<h2>Password</h2>
<form class="card" onsubmit={changePassword}>
  <label>Current password<input type="password" bind:value={current} required autocomplete="current-password" /></label>
  <label>
    New password<input type="password" bind:value={next} required minlength="10" autocomplete="new-password" />
    <small>At least 10 characters.</small>
  </label>
  <div class="actions"><button type="submit">Change the password</button></div>
</form>

<h2>Passkeys</h2>
<p class="muted">Log in with your device's fingerprint, face or screen lock instead of your password.</p>
<PasskeyList
  bind:passkeys
  labels={{
    empty: "No passkeys yet.",
    add: "Add a passkey",
    remove: "Remove",
    added: "Passkey added.",
    unused: "Not used yet",
    lastUsed: (when) => `Last used ${when}`,
    labelPrompt: "Name this passkey",
    confirmRemove: "Remove this passkey? It will no longer log you in.",
  }}
  registration={{ options: () => api.passkeyOptions(), add: (label, credential) => api.addPasskey(label, credential) }}
  remove={(passkey) => api.removePasskey(passkey.id)}
  formatWhen={moment}
  {errorMessage}
  {authenticator}
/>
