<!--
  @component
  The IMAP mailbox reports are read from: the server (filled in by a provider's preset or typed),
  the login, the folders and how often and from when to read them. Tests the connection without
  saving, and saves. Shared by the setup wizard and the settings page; `actions` adds buttons of
  the caller's own beside Save, such as the wizard's "Skip for now".
-->
<script lang="ts">
  import { untrack, type Snippet } from "svelte";
  import type { Api, ConnectionTest, Mailbox, MailboxIn } from "../lib/api";
  import { errorMessage } from "../lib/errors";
  import { OTHER, PRESETS, presetFor } from "../lib/presets";

  let {
    api,
    mailbox = null,
    submitLabel = "Save",
    onSaved,
    actions,
  }: {
    api: Api;
    /** The mailbox as saved, or null when none is. */
    mailbox?: Mailbox | null;
    submitLabel?: string;
    onSaved: (mailbox: Mailbox) => void;
    actions?: Snippet;
  } = $props();

  // The form starts from the saved mailbox, and is the person's to change from there.
  const saved = untrack(() => mailbox);
  /** The mailbox as last saved, which the password belongs to. */
  let basis = $state(saved);
  let preset = $state(saved?.host ? presetFor(saved.host) : PRESETS[0]!.id);
  const chosen = PRESETS.find((one) => one.id === preset);
  let host = $state(saved?.host ?? chosen?.host ?? "");
  let port = $state<number | null>(saved?.port ?? chosen?.port ?? 993);
  let security = $state<MailboxIn["security"]>((saved?.security as MailboxIn["security"] | undefined) ?? "tls");
  let username = $state(saved?.username ?? "");
  let password = $state("");
  let passwordSet = $state(saved?.password_set ?? false);
  let folders = $state((saved?.folders ?? ["INBOX"]).join("\n"));
  let search = $state(saved?.search ?? "");
  let since = $state(saved?.fetch_since ?? "");
  let interval = $state<number | null>(saved?.fetch_interval_minutes ?? 30);
  let afterFetch = $state<MailboxIn["after_fetch"]>((saved?.after_fetch as MailboxIn["after_fetch"] | undefined) ?? "leave");
  let moveTo = $state(saved?.after_fetch_folder ?? "");

  let busy = $state(false);
  let testing = $state(false);
  let error = $state("");
  let result = $state<ConnectionTest | null>(null);

  const hint = $derived(PRESETS.find((one) => one.id === preset)?.hint ?? "");

  /**
   * Why the password must be typed: none is saved, the saved one can no longer be read, or the
   * server or account changed (another mailbox, whose password the saved one is not). Empty when
   * the saved one can be kept.
   */
  const passwordNeeded = $derived.by(() => {
    if (!passwordSet) return "none";
    if (basis?.password_unreadable) return "The saved password can no longer be read; enter it again.";
    const moved =
      host.trim() !== (basis?.host ?? "") ||
      port !== basis?.port ||
      security !== basis?.security ||
      username.trim() !== (basis?.username ?? "");
    return moved ? "Another server or account needs its password." : "";
  });

  /** Fill the server in from the chosen provider; "Other" leaves it as it is. */
  function applyPreset(): void {
    const picked = PRESETS.find((one) => one.id === preset);
    if (!picked) return;
    host = picked.host;
    port = picked.port;
    security = picked.security;
  }

  /** The form as the API takes it. An empty password keeps the saved one. */
  function body(): MailboxIn {
    const names = folders
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    return {
      host: host.trim(),
      port: port ?? 993,
      security,
      username: username.trim(),
      password: password === "" ? null : password,
      folders: names.length > 0 ? names : ["INBOX"],
      search: search.trim() || null,
      after_fetch: afterFetch,
      after_fetch_folder: afterFetch === "move" ? moveTo.trim() : null,
      fetch_interval_minutes: interval ?? 30,
      fetch_since: since || null,
    };
  }

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = "";
    try {
      const answer = await api.saveMailbox(body());
      password = "";
      passwordSet = answer.password_set;
      basis = answer;
      onSaved(answer);
    } catch (failure) {
      error = errorMessage(failure);
    } finally {
      busy = false;
    }
  }

  async function test(): Promise<void> {
    testing = true;
    error = "";
    result = null;
    try {
      result = await api.testMailbox(body());
    } catch (failure) {
      error = errorMessage(failure);
    } finally {
      testing = false;
    }
  }

  const count = (n: number) => `${n} ${n === 1 ? "message" : "messages"} to read`;
</script>

<form class="card" onsubmit={save}>
  <label>
    Provider
    <select bind:value={preset} onchange={applyPreset}>
      {#each PRESETS as one (one.id)}<option value={one.id}>{one.label}</option>{/each}
      <option value={OTHER}>Other</option>
    </select>
  </label>
  <div class="field-row">
    <label class="grow">
      Server<input bind:value={host} required maxlength="255" autocapitalize="none" spellcheck="false" />
    </label>
    <label class="port">Port<input type="number" bind:value={port} required min="1" max="65535" /></label>
    <label>
      Security
      <select bind:value={security}>
        <option value="tls">TLS</option>
        <option value="starttls">STARTTLS</option>
      </select>
    </label>
  </div>
  <div class="field-row">
    <label class="grow">
      Username<input bind:value={username} required maxlength="255" autocomplete="username" autocapitalize="none" />
    </label>
    <label class="grow">
      Password
      <input
        type="password"
        bind:value={password}
        required={passwordNeeded !== ""}
        maxlength="500"
        placeholder={passwordNeeded ? "" : "unchanged"}
        autocomplete="off"
      />
      {#if passwordNeeded && passwordNeeded !== "none"}<small>{passwordNeeded}</small>{/if}
    </label>
  </div>
  {#if hint}<p class="hint"><small>{hint}</small></p>{/if}
  <label>
    Folders
    <textarea bind:value={folders} rows="3" autocapitalize="none" spellcheck="false"></textarea>
    <small>One per line; INBOX when empty.</small>
  </label>
  <div class="field-row">
    <label class="grow">
      Read reports since<input type="date" bind:value={since} />
      <small>For the first fetch; empty reads every report in the folders.</small>
    </label>
    <label class="grow">
      Fetch every (minutes)<input type="number" bind:value={interval} required min="5" max="1440" />
      <small>Between 5 and 1440.</small>
    </label>
  </div>
  <div class="field-row">
    <label class="grow">
      After fetching a message
      <select bind:value={afterFetch}>
        <option value="leave">Leave it as it is</option>
        <option value="read">Mark it as read</option>
        <option value="move">Move it to a folder</option>
      </select>
    </label>
    {#if afterFetch === "move"}
      <label class="grow">Move to folder<input bind:value={moveTo} required maxlength="255" autocapitalize="none" /></label>
    {/if}
  </div>
  <details open={search !== ""}>
    <summary>Advanced</summary>
    <label>
      Search criteria
      <input bind:value={search} maxlength="500" autocapitalize="none" spellcheck="false" />
      <small>Optional IMAP search criteria every message must also match, e.g. FROM "dmarc".</small>
    </label>
  </details>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if result}
    <div class="alert {result.ok ? 'ok' : 'bad'}" role={result.ok ? "status" : "alert"}>
      {#if result.problem}
        <strong>{result.auth_failed ? "The server refused the login." : "Could not connect."}</strong>
        {result.problem}
      {:else}
        <strong>{result.ok ? "Connected." : "Connected, but a folder was not found."}</strong>
        <ul>
          {#each result.folders as folder (folder.folder)}
            <li>{folder.folder}: {folder.exists ? count(folder.candidates) : "not found"}</li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
  <div class="actions">
    <button type="submit" disabled={busy}>{busy ? "Saving…" : submitLabel}</button>
    <button type="button" class="secondary" disabled={testing} onclick={test}>
      {testing ? "Testing…" : "Test connection"}
    </button>
    {@render actions?.()}
  </div>
</form>
